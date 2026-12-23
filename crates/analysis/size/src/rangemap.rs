//! Labelings of an address space, as bloaty builds them: every byte gets
//! at most one label, the first one given (later labels fill only what is
//! still unlabeled), and ranges may record the address they translate to
//! in another domain (memory address to file offset, or back).
//!
//! An image's [`DualMap`]s, one per *data source* (sections, symbols,
//! compilands, ...), are combined by [`sweep`] into runs of bytes that
//! have one label in each.

use std::collections::BTreeMap;
use std::sync::Arc;

use turbonop_hash::Map;

/// Interned labels.
///
/// The index is by each name's hash (computed once, and for a batch of
/// names on every core: see [`Labels::intern_many`]), the names compared
/// on a match; names whose hashes collide with another's are indexed by
/// name apart.
#[derive(Clone, Debug, Default)]
pub struct Labels {
    names: Vec<Arc<str>>,
    index: Map<u64, u32>,
    collided: Map<Arc<str>, u32>,
}

/// A name's hash, for the index.
fn name_hash(name: &str) -> u64 {
    use std::hash::BuildHasher;
    turbonop_hash::State::default().hash_one(name)
}

/// A label's index in its [`Labels`].
pub type Label = u32;

impl Labels {
    pub fn intern(&mut self, name: &str) -> Label {
        let h = name_hash(name);
        self.intern_hashed(name, h, |n| Arc::from(n))
    }

    /// Each name's label, interning those new: the names hashed on every
    /// core first (a big program's symbols: most of the time interning
    /// takes is hashing their long names).
    pub fn intern_many(&mut self, names: &[&str]) -> Vec<Label> {
        let hashes = turbonop_par::map(names, 16 * 1024, |n| name_hash(n));
        names
            .iter()
            .zip(hashes)
            .map(|(n, h)| self.intern_hashed(n, h, |n| Arc::from(n)))
            .collect()
    }

    fn intern_hashed(&mut self, name: &str, h: u64, make: impl FnOnce(&str) -> Arc<str>) -> Label {
        let next = || u32::try_from(self.names.len()).expect("fewer than 2^32 labels");
        match self.index.get(&h) {
            Some(&i) if &*self.names[i as usize] == name => i,
            Some(_) => {
                // (Another name with this hash: by name.)
                if let Some(&i) = self.collided.get(name) {
                    return i;
                }
                let i = next();
                let name = make(name);
                self.names.push(name.clone());
                self.collided.insert(name, i);
                i
            }
            None => {
                let i = next();
                self.names.push(make(name));
                self.index.insert(h, i);
                i
            }
        }
    }

    pub fn name(&self, label: Label) -> &str {
        &self.names[label as usize]
    }

    /// The label's name, shared.
    pub fn shared(&self, label: Label) -> &Arc<str> {
        &self.names[label as usize]
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
}

/// One labeled range of a [`RangeMap`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Entry {
    pub start: u64,
    pub end: u64,
    pub label: Label,
    /// Where `start` lies in the other domain, if the range maps there
    /// (byte for byte).
    pub other: Option<u64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Value {
    end: u64,
    label: Label,
    other: Option<u64>,
}

/// Disjoint labeled ranges of one address space.
#[derive(Clone, Debug, Default)]
pub struct RangeMap {
    map: BTreeMap<u64, Value>,
    /// A buffer for gaps, kept to save allocations.
    scratch: Vec<(u64, u64)>,
}

impl PartialEq for RangeMap {
    fn eq(&self, other: &Self) -> bool {
        self.map == other.map
    }
}

impl Eq for RangeMap {}

impl RangeMap {
    pub fn new() -> Self {
        Self::default()
    }

    /// Labels what is still unlabeled of `[start, end)`.
    pub fn add(&mut self, start: u64, end: u64, label: Label) {
        self.add_dual(start, end, None, label);
    }

    /// Labels what is still unlabeled of `[start, end)`, recording that it
    /// maps to `[other, other + (end - start))` in the other domain.
    pub fn add_dual(&mut self, start: u64, end: u64, other: Option<u64>, label: Label) {
        let mut gaps = std::mem::take(&mut self.scratch);
        self.gaps_into(start, end, &mut gaps);
        for &(s, e) in &gaps {
            let other = other.map(|o| o.wrapping_add(s - start));
            self.map.insert(
                s,
                Value {
                    end: e,
                    label,
                    other,
                },
            );
        }
        self.scratch = gaps;
    }

    /// Labels what is unlabeled of each of `base`'s ranges (disjoint, as a
    /// map's are) with the label `f` gives its, as [`RangeMap::add_dual`]
    /// of each would: in one pass, the new entries merged in at once
    /// (thousands of gaps between a map's symbols, each inserted alone,
    /// was most of filling).
    pub fn fill_from(&mut self, base: &RangeMap, mut f: impl FnMut(Label) -> Label) {
        // (Many ranges, among many: one walk through both, in order,
        // rather than a search of this map for each.)
        if base.map.len() >= 64 && self.map.len() >= 64 {
            return self.fill_from_merging(base, f);
        }
        let mut fresh: Vec<(u64, Value)> = Vec::new();
        let mut gaps = std::mem::take(&mut self.scratch);
        for e in base.iter() {
            let label = f(e.label);
            self.gaps_into(e.start, e.end, &mut gaps);
            fresh.extend(gaps.iter().map(|&(s, end)| {
                let other = e.other.map(|o| o.wrapping_add(s - e.start));
                (s, Value { end, label, other })
            }));
        }
        self.scratch = gaps;
        match fresh.len() {
            0 => {}
            // (A few: inserted.)
            n if n < 64 || n * 8 < self.map.len() => self.map.extend(fresh),
            // (Many: the map rebuilt from both, in order, at once.)
            _ => {
                let mut all: Vec<(u64, Value)> =
                    std::mem::take(&mut self.map).into_iter().collect();
                all.extend(fresh);
                // (Two runs in order: the stable sort merges them.)
                all.sort_by_key(|&(s, _)| s);
                self.map = all.into_iter().collect();
            }
        }
    }

    /// [`RangeMap::fill_from`] by one walk through this map's entries and
    /// `base`'s together (both disjoint and in order), the map rebuilt
    /// from both at once.
    fn fill_from_merging(&mut self, base: &RangeMap, f: impl FnMut(Label) -> Label) {
        self.fill_from_entries(base.iter(), base.map.len(), f);
    }

    /// Labels what is unlabeled of each of `entries` (disjoint, in order;
    /// about `n` of them) with the label `f` gives its: one walk through
    /// them and this map's entries together, the map rebuilt at once.
    pub fn fill_from_entries(
        &mut self,
        entries: impl IntoIterator<Item = Entry>,
        n: usize,
        mut f: impl FnMut(Label) -> Label,
    ) {
        let old = std::mem::take(&mut self.map);
        let mut all: Vec<(u64, Value)> = Vec::with_capacity(old.len() + n);
        let mut mine = old.iter().map(|(&s, &v)| (s, v)).peekable();
        // How far this map's entries so far reach.
        let mut covered = 0u64;
        let mut last: Option<(Label, Label)> = None;
        for b in entries {
            let mut cur = b.start.max(covered);
            while cur < b.end {
                // This map's entries from before `cur`, kept as they are.
                while let Some((s, v)) = mine.next_if(|(s, _)| *s <= cur) {
                    covered = covered.max(v.end);
                    cur = cur.max(v.end);
                    all.push((s, v));
                }
                if cur >= b.end {
                    break;
                }
                // Unlabeled from `cur` to this map's next entry (or `b`'s end).
                let next = mine.peek().map_or(b.end, |(s, _)| (*s).min(b.end));
                if next > cur {
                    let label = match last {
                        Some((from, to)) if from == b.label => to,
                        _ => {
                            let to = f(b.label);
                            last = Some((b.label, to));
                            to
                        }
                    };
                    let other = b.other.map(|o| o.wrapping_add(cur - b.start));
                    all.push((
                        cur,
                        Value {
                            end: next,
                            label,
                            other,
                        },
                    ));
                }
                cur = next;
            }
        }
        all.extend(mine);
        // (In order already: each fill ends where the next entry starts.)
        debug_assert!(all.windows(2).all(|w| w[0].1.end <= w[1].0));
        self.map = all.into_iter().collect();
        // (Freed on another thread: a big map's nodes take a while.)
        if old.len() > 64 * 1024 {
            std::thread::spawn(move || drop(old));
        }
    }

    /// The unlabeled parts of `[start, end)`.
    pub fn gaps(&self, start: u64, end: u64) -> Vec<(u64, u64)> {
        let mut out = Vec::new();
        self.gaps_into(start, end, &mut out);
        out
    }

    /// Replaces `out` with the unlabeled parts of `[start, end)`.
    fn gaps_into(&self, start: u64, end: u64, out: &mut Vec<(u64, u64)>) {
        out.clear();
        // Past everything labeled (as sorted symbols come): all of it.
        if self
            .map
            .last_key_value()
            .is_none_or(|(_, v)| v.end <= start)
        {
            if start < end {
                out.push((start, end));
            }
            return;
        }
        let mut cur = start;
        if let Some((_, v)) = self.map.range(..=cur).next_back()
            && v.end > cur
        {
            cur = v.end;
        }
        // (One walk through the entries within: they are disjoint and in
        // order, so each gap is between one's end and the next's start.)
        if cur < end {
            for (&s, v) in self.map.range(cur..end) {
                if s > cur {
                    out.push((cur, s));
                }
                cur = cur.max(v.end);
                if cur >= end {
                    break;
                }
            }
            if cur < end {
                out.push((cur, end));
            }
        }
    }

    /// The entry containing `addr`.
    pub fn get(&self, addr: u64) -> Option<Entry> {
        let (&start, v) = self.map.range(..=addr).next_back()?;
        (addr < v.end).then_some(Entry {
            start,
            end: v.end,
            label: v.label,
            other: v.other,
        })
    }

    /// `addr` in the other domain.
    pub fn translate(&self, addr: u64) -> Option<u64> {
        let e = self.get(addr)?;
        Some(e.other?.wrapping_add(addr - e.start))
    }

    /// Whether every byte of `[start, end)` is labeled.
    pub fn covers(&self, start: u64, end: u64) -> bool {
        self.gaps(start, end).is_empty()
    }

    /// The entries overlapping `[start, end)`, in order.
    pub fn overlapping(&self, start: u64, end: u64) -> impl Iterator<Item = Entry> + '_ {
        let first = match self.map.range(..=start).next_back() {
            Some((&s, v)) if v.end > start => s,
            _ => start,
        };
        self.map
            .range(first..end.max(first))
            .map(|(&start, v)| Entry {
                start,
                end: v.end,
                label: v.label,
                other: v.other,
            })
    }

    /// Labels what is still unlabeled of `[start, end)` within the ranges
    /// of `base`, and the same bytes, where `base` translates them, in
    /// `other` (this map's counterpart in the other domain). Returns how
    /// many bytes of the range `base` covers.
    pub fn add_translated(
        &mut self,
        start: u64,
        end: u64,
        label: Label,
        base: &RangeMap,
        other: &mut RangeMap,
    ) -> u64 {
        let mut covered = 0;
        let mut gaps = std::mem::take(&mut self.scratch);
        for b in base.overlapping(start, end) {
            let (s, e) = (start.max(b.start), end.min(b.end));
            if s >= e {
                continue;
            }
            covered += e - s;
            // Only the newly labeled bytes go to the other domain, so that
            // both domains agree on who owns what.
            self.gaps_into(s, e, &mut gaps);
            for &(gs, ge) in &gaps {
                let translated = b.other.map(|o| o.wrapping_add(gs - b.start));
                self.map.insert(
                    gs,
                    Value {
                        end: ge,
                        label,
                        other: translated,
                    },
                );
                if let Some(t) = translated {
                    other.add_dual(t, t.wrapping_add(ge - gs), Some(gs), label);
                }
            }
        }
        self.scratch = gaps;
        covered
    }

    pub fn iter(&self) -> impl Iterator<Item = Entry> + '_ {
        self.map.iter().map(|(&start, v)| Entry {
            start,
            end: v.end,
            label: v.label,
            other: v.other,
        })
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Unlabels `[start, end)`: the entries overlapping it are cut, the
    /// parts outside it kept. Returns the parts removed, in order (each
    /// with its translation, if it had one).
    pub fn remove(&mut self, start: u64, end: u64) -> Vec<Entry> {
        let hit: Vec<Entry> = self
            .overlapping(start, end)
            .filter(|e| e.end > start)
            .collect();
        let mut removed = Vec::with_capacity(hit.len());
        for e in hit {
            self.map.remove(&e.start);
            let at = |a: u64| e.other.map(|o| o.wrapping_add(a - e.start));
            if e.start < start {
                self.map.insert(
                    e.start,
                    Value {
                        end: start,
                        label: e.label,
                        other: e.other,
                    },
                );
            }
            if e.end > end {
                self.map.insert(
                    end,
                    Value {
                        end: e.end,
                        label: e.label,
                        other: at(end),
                    },
                );
            }
            let (s, t) = (e.start.max(start), e.end.min(end));
            removed.push(Entry {
                start: s,
                end: t,
                label: e.label,
                other: at(s),
            });
        }
        removed
    }

    /// The number of bytes labeled.
    pub fn total(&self) -> u64 {
        self.map.iter().map(|(&s, v)| v.end - s).sum()
    }

    /// Gives every entry the label `f` maps its label to.
    pub fn relabel(&mut self, mut f: impl FnMut(Label) -> Label) {
        for v in self.map.values_mut() {
            v.label = f(v.label);
        }
    }

    /// bloaty's padding rule (`RangeMap::Compress`): a range of at most 16
    /// bytes with a fallback label (`[section .text]`, `[Unmapped]`: one
    /// that `is_fallback` says starts with `[`) right after a range with
    /// another label is taken to be that range's padding, and labeled as
    /// it. bloaty adds a range a piece at a time, one per range of the base
    /// map it covers, so ranges are cut at `base`'s boundaries first. For
    /// rolling up only: translations are not kept.
    ///
    /// Unlike bloaty's, a range that begins at one of `starts` (in order:
    /// where sections, or a module's functions, begin) is no padding of what
    /// lies before it: it is the first bytes of something else, a table's
    /// header say.
    pub fn with_padding_absorbed(
        &self,
        base: &RangeMap,
        starts: &[u64],
        is_fallback: impl Fn(Label) -> bool,
    ) -> RangeMap {
        let mut out = RangeMap::new();
        let mut last: Option<(u64, Value)> = None;
        let mut pieces = Vec::new();
        for (&start, &whole) in &self.map {
            // The entry, cut where base ranges begin or end within it.
            pieces.clear();
            let mut at = start;
            for b in base.overlapping(start, whole.end) {
                for cut in [b.start, b.end] {
                    if cut > at && cut < whole.end {
                        pieces.push((at, cut));
                        at = cut;
                    }
                }
            }
            pieces.push((at, whole.end));
            for &(s, e) in &pieces {
                let v = Value {
                    end: e,
                    label: whole.label,
                    other: None,
                };
                if let Some((_, lv)) = &mut last
                    && lv.end == s
                    && (lv.label == v.label
                        || (!is_fallback(lv.label)
                            && is_fallback(v.label)
                            && e - s <= 16
                            && starts.binary_search(&s).is_err()))
                {
                    lv.end = e;
                    lv.other = None;
                    continue;
                }
                if let Some((ls, lv)) = last.take() {
                    out.map.insert(ls, lv);
                }
                last = Some((s, v));
            }
        }
        if let Some((ls, lv)) = last {
            out.map.insert(ls, lv);
        }
        out
    }

    /// Merges touching entries with the same label (and, if they have
    /// one, a contiguous translation).
    pub fn compress(&mut self) {
        // (In order: a map built from them in bulk, not entry by entry.)
        let mut out: Vec<(u64, Value)> = Vec::with_capacity(self.map.len());
        let mut last: Option<(u64, Value)> = None;
        for (&s, &v) in &self.map {
            if let Some((ls, lv)) = &mut last
                && lv.end == s
                && lv.label == v.label
                && match (lv.other, v.other) {
                    (None, None) => true,
                    (Some(a), Some(b)) => a.wrapping_add(s - *ls) == b,
                    _ => false,
                }
            {
                lv.end = v.end;
                continue;
            }
            if let Some(entry) = last.take() {
                out.push(entry);
            }
            last = Some((s, v));
        }
        out.extend(last);
        let old = std::mem::replace(&mut self.map, out.into_iter().collect());
        // (Freed on another thread: a big map's nodes take a while.)
        if old.len() > 64 * 1024 {
            std::thread::spawn(move || drop(old));
        }
    }
}

/// A labeling of both domains: memory addresses and file offsets.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct DualMap {
    pub vm: RangeMap,
    pub file: RangeMap,
}

impl DualMap {
    /// A range in memory and in the file: the first `min(vm_size,
    /// file_size)` bytes map to each other, the rest of each is labeled in
    /// its own domain only (zero fill in memory, or file padding).
    pub fn add_range(&mut self, vm: u64, vm_size: u64, file: u64, file_size: u64, label: Label) {
        let common = vm_size.min(file_size);
        self.vm.add_dual(vm, vm + common, Some(file), label);
        self.file.add_dual(file, file + common, Some(vm), label);
        self.vm.add(vm + common, vm + vm_size, label);
        self.file.add(file + common, file + file_size, label);
    }

    /// A memory range, labeled in the file too where `base` maps it there;
    /// only the parts `base` covers are labeled.
    pub fn add_vm(&mut self, start: u64, end: u64, label: Label, base: &DualMap) -> u64 {
        self.vm
            .add_translated(start, end, label, &base.vm, &mut self.file)
    }

    /// A file range, labeled in memory too where `base` maps it there;
    /// only the parts `base` covers are labeled.
    pub fn add_file(&mut self, start: u64, end: u64, label: Label, base: &DualMap) -> u64 {
        self.file
            .add_translated(start, end, label, &base.file, &mut self.vm)
    }

    /// Labels everything `base` labels that this map doesn't, with the
    /// label `fallback` gives `base`'s label (bloaty's `[section .text]`).
    pub fn fill_from(&mut self, base: &DualMap, mut fallback: impl FnMut(Label) -> Label) {
        self.vm.fill_from(&base.vm, &mut fallback);
        self.file.fill_from(&base.file, &mut fallback);
    }

    /// Labels what this map doesn't of `vm` and `file` (each disjoint and
    /// in order) with their labels: memory and the file at once.
    pub fn fill_from_entries(&mut self, vm: &[Entry], file: &[Entry]) {
        let DualMap { vm: v, file: f } = self;
        std::thread::scope(|s| {
            s.spawn(|| v.fill_from_entries(vm.iter().copied(), vm.len(), |l| l));
            f.fill_from_entries(file.iter().copied(), file.len(), |l| l);
        });
    }
}

/// Where things that padding doesn't run on into begin (see
/// [`RangeMap::with_padding_absorbed`]), in each domain, in order.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Starts {
    pub vm: Vec<u64>,
    pub file: Vec<u64>,
}

impl Starts {
    /// The starts of `sections`' ranges that `is_section` accepts the
    /// labels of, and the file offsets `more`.
    pub fn of(
        sections: &DualMap,
        is_section: impl Fn(Label) -> bool,
        more: impl IntoIterator<Item = u64>,
    ) -> Self {
        let starts = |map: &RangeMap| -> Vec<u64> {
            map.iter()
                .filter(|e| is_section(e.label))
                .map(|e| e.start)
                .collect()
        };
        let (vm, mut file) = (starts(&sections.vm), starts(&sections.file));
        file.extend(more);
        file.sort_unstable();
        file.dedup();
        Self { vm, file }
    }
}

/// Calls `f(start, end, labels)` for each run of bytes that `maps` label
/// alike, in address order, over the bytes the first map (the base)
/// labels; `labels[i]` is `maps[i]`'s label, or `None` where it has none.
pub fn sweep(maps: &[&RangeMap], mut f: impl FnMut(u64, u64, &[Option<Label>])) {
    let Some(base) = maps.first() else {
        return;
    };
    let entries: Vec<Vec<Entry>> = maps.iter().map(|m| m.iter().collect()).collect();
    let mut index = vec![0usize; maps.len()];
    let mut labels = vec![None; maps.len()];
    for b in base.iter() {
        let mut cur = b.start;
        while cur < b.end {
            let mut next = b.end;
            for (k, list) in entries.iter().enumerate() {
                let i = &mut index[k];
                while *i < list.len() && list[*i].end <= cur {
                    *i += 1;
                }
                match list.get(*i) {
                    Some(e) if e.start <= cur => {
                        labels[k] = Some(e.label);
                        next = next.min(e.end);
                    }
                    Some(e) => {
                        labels[k] = None;
                        next = next.min(e.start);
                    }
                    None => labels[k] = None,
                }
            }
            f(cur, next, &labels);
            cur = next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(m: &RangeMap) -> Vec<(u64, u64, Label, Option<u64>)> {
        m.iter()
            .map(|e| (e.start, e.end, e.label, e.other))
            .collect()
    }

    #[test]
    fn first_label_wins() {
        let mut m = RangeMap::new();
        m.add(10, 20, 1);
        m.add(0, 30, 2);
        m.add(15, 25, 3);
        m.add(5, 5, 4);
        assert_eq!(
            entries(&m),
            [(0, 10, 2, None), (10, 20, 1, None), (20, 30, 2, None)]
        );
        assert_eq!(m.total(), 30);
        assert!(m.covers(0, 30));
        assert!(!m.covers(0, 31));
        assert_eq!(m.gaps(25, 40), [(30, 40)]);
        assert_eq!(m.get(10).unwrap().label, 1);
        assert_eq!(m.get(30), None);
    }

    #[test]
    fn gaps_between_many_entries() {
        let mut m = RangeMap::new();
        for i in 0..10 {
            m.add(i * 10, i * 10 + 5, 1);
        }
        m.add(3, 97, 2);
        assert_eq!(m.total(), 97 - 3 + 3);
        for i in 0..10 {
            assert_eq!(m.get(i * 10 + 2).unwrap().label, 1);
        }
        assert_eq!(m.get(7).unwrap().label, 2);
        assert_eq!(m.get(96).unwrap().label, 2);
        assert_eq!(m.get(97), None);
    }

    #[test]
    fn dual_ranges_translate() {
        let mut m = RangeMap::new();
        m.add_dual(0x1000, 0x2000, Some(0x400), 1);
        m.add_dual(0x800, 0x1800, Some(0), 2);
        assert_eq!(m.translate(0x1234), Some(0x634));
        // The second range's unlabeled part keeps its own translation.
        assert_eq!(m.translate(0x900), Some(0x100));
        assert_eq!(m.translate(0x2000), None);
    }

    #[test]
    fn dual_map_ranges_and_padding() {
        let mut d = DualMap::default();
        // 0x30 bytes in memory, 0x20 in the file: 0x10 of zero fill.
        d.add_range(0x1000, 0x30, 0x400, 0x20, 1);
        // 0x10 in memory, 0x20 in the file: 0x10 of file padding.
        d.add_range(0x2000, 0x10, 0x600, 0x20, 2);
        assert_eq!(
            entries(&d.vm),
            [
                (0x1000, 0x1020, 1, Some(0x400)),
                (0x1020, 0x1030, 1, None),
                (0x2000, 0x2010, 2, Some(0x600)),
            ]
        );
        assert_eq!(
            entries(&d.file),
            [
                (0x400, 0x420, 1, Some(0x1000)),
                (0x600, 0x610, 2, Some(0x2000)),
                (0x610, 0x620, 2, None),
            ]
        );
    }

    #[test]
    fn translated_ranges_follow_the_base() {
        let mut base = DualMap::default();
        base.add_range(0x1000, 0x100, 0x400, 0x80, 1);
        base.add_range(0x2000, 0x100, 0x600, 0x100, 2);
        let mut d = DualMap::default();
        // Straddles the zero fill of the first range and the gap before
        // the second; only covered bytes are labeled.
        let covered = d.add_vm(0x1070, 0x2010, 5, &base);
        assert_eq!(covered, 0x90 + 0x10);
        assert_eq!(
            entries(&d.vm),
            [
                (0x1070, 0x1080, 5, Some(0x470)),
                (0x1080, 0x1100, 5, None),
                (0x2000, 0x2010, 5, Some(0x600)),
            ]
        );
        assert_eq!(
            entries(&d.file),
            [
                (0x470, 0x480, 5, Some(0x1070)),
                (0x600, 0x610, 5, Some(0x2000))
            ]
        );
        // A file range labels memory too.
        d.add_file(0x400, 0x480, 6, &base);
        assert_eq!(d.vm.get(0x1000).unwrap().label, 6);
        assert_eq!(d.vm.get(0x1075).unwrap().label, 5);
        // Outside the base: nothing.
        assert_eq!(d.add_vm(0x5000, 0x6000, 7, &base), 0);
    }

    /// Disjoint ranges in order, of random lengths and gaps, labeled
    /// `label0 +` their index, from `seed`.
    fn random_ranges(seed: &mut u64, n: usize, label0: Label, other: bool) -> Vec<Entry> {
        let mut next = || {
            *seed = seed.wrapping_mul(6_364_136_223_846_793_005).wrapping_add(1);
            *seed >> 33
        };
        let mut at = next() % 8;
        (0..n)
            .map(|i| {
                let start = at + next() % 6;
                let end = start + 1 + next() % 12;
                at = end;
                Entry {
                    start,
                    end,
                    label: label0 + i as Label,
                    other: other.then(|| 1000 + start * 2),
                }
            })
            .collect()
    }

    /// Filling by one walk (many ranges among many: entries that cross
    /// the base's ranges, start within them, or lie between them) labels
    /// as adding each of the base's ranges alone does.
    #[test]
    fn fill_by_merging_is_fill_by_adding() {
        let mut seed = 7u64;
        for round in 0..300 {
            let mine = random_ranges(&mut seed, 1 + round % 90, 0, round % 2 == 0);
            let base = random_ranges(&mut seed, 1 + (round * 7) % 110, 500, true);
            let mut merged = RangeMap::new();
            let mut added = RangeMap::new();
            for e in &mine {
                merged.add_dual(e.start, e.end, e.other, e.label);
                added.add_dual(e.start, e.end, e.other, e.label);
            }
            let f = |l: Label| l + 10_000;
            merged.fill_from_entries(base.iter().copied(), base.len(), f);
            for b in &base {
                added.add_dual(b.start, b.end, b.other, f(b.label));
            }
            assert_eq!(entries(&merged), entries(&added), "round {round}");
        }
    }

    #[test]
    fn fill_from_the_base() {
        let mut base = DualMap::default();
        base.add_range(0x1000, 0x100, 0x400, 0x100, 1);
        let mut d = DualMap::default();
        d.add_vm(0x1010, 0x1020, 5, &base);
        d.fill_from(&base, |l| l + 100);
        assert_eq!(
            entries(&d.vm),
            [
                (0x1000, 0x1010, 101, Some(0x400)),
                (0x1010, 0x1020, 5, Some(0x410)),
                (0x1020, 0x1100, 101, Some(0x420)),
            ]
        );
        assert_eq!(d.file.total(), 0x100);
    }

    #[test]
    fn compress_merges_alike_neighbors() {
        let mut m = RangeMap::new();
        m.add_dual(0, 10, Some(100), 1);
        m.add_dual(10, 20, Some(110), 1);
        m.add_dual(20, 30, Some(200), 1);
        m.add(30, 40, 1);
        m.add(40, 50, 1);
        m.add(50, 60, 2);
        m.compress();
        assert_eq!(
            entries(&m),
            [
                (0, 20, 1, Some(100)),
                (20, 30, 1, Some(200)),
                (30, 50, 1, None),
                (50, 60, 2, None)
            ]
        );
    }

    /// Short fallback ranges are padding of the range before them, but not
    /// where something else starts.
    #[test]
    fn padding_ends_where_something_starts() {
        let fallback = |l: Label| l >= 100;
        let mut base = RangeMap::new();
        base.add(0, 100, 0);
        let mut m = RangeMap::new();
        m.add(0, 10, 1);
        m.add(10, 20, 100);
        m.add(20, 30, 2);
        m.add(30, 34, 100);
        // (A gap before a section, then the section's first bytes.)
        m.add(34, 44, 101);
        m.add(44, 64, 3);
        m.add(64, 81, 100);
        let absorbed = |starts: &[u64]| -> Vec<(u64, u64, Label)> {
            m.with_padding_absorbed(&base, starts, fallback)
                .iter()
                .map(|e| (e.start, e.end, e.label))
                .collect()
        };
        assert_eq!(
            absorbed(&[]),
            [(0, 20, 1), (20, 44, 2), (44, 64, 3), (64, 81, 100)]
        );
        assert_eq!(
            absorbed(&[10, 34]),
            [
                (0, 10, 1),
                (10, 20, 100),
                (20, 34, 2),
                (34, 44, 101),
                (44, 64, 3),
                (64, 81, 100)
            ]
        );
    }

    #[test]
    fn sweeps_split_at_every_boundary() {
        let mut a = RangeMap::new();
        a.add(0, 100, 0);
        a.add(200, 250, 1);
        let mut b = RangeMap::new();
        b.add(0, 40, 10);
        b.add(40, 120, 11);
        b.add(210, 250, 12);
        let mut c = RangeMap::new();
        c.add(20, 60, 20);
        let mut runs = Vec::new();
        sweep(&[&a, &b, &c], |s, e, l| runs.push((s, e, l.to_vec())));
        assert_eq!(
            runs,
            [
                (0, 20, vec![Some(0), Some(10), None]),
                (20, 40, vec![Some(0), Some(10), Some(20)]),
                (40, 60, vec![Some(0), Some(11), Some(20)]),
                (60, 100, vec![Some(0), Some(11), None]),
                (200, 210, vec![Some(1), None, None]),
                (210, 250, vec![Some(1), Some(12), None]),
            ]
        );
        let mut n = 0;
        sweep(&[], |_, _, _| n += 1);
        assert_eq!(n, 0);
    }

    #[test]
    fn labels_intern() {
        let mut l = Labels::default();
        let a = l.intern(".text");
        let b = l.intern(".data");
        assert_eq!(l.intern(".text"), a);
        assert_ne!(a, b);
        assert_eq!(l.name(b), ".data");
        assert_eq!(l.len(), 2);
    }
}
