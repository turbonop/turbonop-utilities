//! Units read on every core, each apart, and what they gave put together
//! in the units' order: the result is what one thread reading them in turn
//! gives, whatever the schedule.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Mutex, PoisonError};

use turbonop_dwarf::{Abbrev, Die, Unit};

use super::{DwarfInfo, UnitMeta, Walk, Walked, is_scope};

/// The fewest bytes of units worth more than one thread.
const MIN_BYTES: u64 = 256 << 10;

/// The threads units are read on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Threads {
    /// The pool's.
    Pool,
    /// Threads of their own: for what is made once, while others wait for
    /// it. (A thread of the pool that waits for its work takes other work
    /// meanwhile, which might ask for the very thing being made, and wait
    /// for ever.)
    Own,
}

/// `read` of each index of `0..len`, in order, on `threads`; the dearest
/// (by `cost`, in bytes) first. On the caller's thread if there is little
/// to read.
pub(super) fn balanced<R: Send>(
    threads: Threads,
    len: usize,
    cost: impl Fn(usize) -> u64,
    read: impl Fn(usize) -> R + Sync,
) -> Vec<R> {
    let count = turbonop_par::threads().min(len);
    let bytes = (0..len).fold(0u64, |n, i| n.saturating_add(cost(i)));
    if count < 2 || bytes < MIN_BYTES {
        return (0..len).map(read).collect();
    }
    if threads == Threads::Pool {
        return turbonop_par::map_costed(len, cost, read);
    }
    let mut order: Vec<usize> = (0..len).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(cost(i)));
    let next = AtomicUsize::new(0);
    let done: Mutex<Vec<(usize, R)>> = Mutex::new(Vec::with_capacity(len));
    let inherited = turbonop_par::inherited();
    turbonop_par::on_threads(count, &|| {
        turbonop_par::with_inherited(inherited, || {
            let mut mine = Vec::new();
            while let Some(&i) = order.get(next.fetch_add(1, Ordering::Relaxed)) {
                mine.push((i, read(i)));
            }
            done.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .append(&mut mine);
        });
    });
    let mut done = done.into_inner().unwrap_or_else(PoisonError::into_inner);
    done.sort_unstable_by_key(|d| d.0);
    done.into_iter().map(|d| d.1).collect()
}

impl DwarfInfo<'_> {
    /// `read` of each unit, on every core, in the order units are walked
    /// in.
    pub(super) fn by_unit<R: Send>(
        &self,
        threads: Threads,
        read: impl Fn(&UnitMeta) -> R + Sync,
    ) -> Vec<R> {
        let index = self.index();
        let units: Vec<&UnitMeta> = index.order.iter().map(|&i| &index.units[i]).collect();
        self.read_units(threads, &units, read)
    }

    /// `read` of each unit, on every core, in the index's order.
    pub(super) fn each_unit<R: Send>(&self, read: impl Fn(&UnitMeta) -> R + Sync) -> Vec<R> {
        let units: Vec<&UnitMeta> = self.index().units.iter().collect();
        self.read_units(Threads::Pool, &units, read)
    }

    /// `read` of each of `units`, in order. The DIEs' ranges are bounded
    /// all told (see [`super::RANGES_PER_BYTE`]): if units read at once
    /// came to the bound, which of them had their ranges cut short is a
    /// matter of chance, and they are read again in turn. (Once: the bound
    /// has then been reached for good. One unit leaves nothing to chance.)
    fn read_units<R: Send>(
        &self,
        threads: Threads,
        units: &[&UnitMeta],
        read: impl Fn(&UnitMeta) -> R + Sync,
    ) -> Vec<R> {
        let before = self.ranges_left.load(Ordering::Relaxed);
        let out = balanced(
            threads,
            units.len(),
            |i| units[i].end.saturating_sub(units[i].offset),
            |i| read(units[i]),
        );
        if units.len() < 2 || before == 0 || self.ranges_left.load(Ordering::Relaxed) != 0 {
            return out;
        }
        drop(out);
        self.ranges_left.store(before, Ordering::Relaxed);
        units.iter().map(|m| read(m)).collect()
    }

    /// What `f` gives each unit's DIEs' walk to add to, for every unit, one
    /// after another (see [`DwarfInfo::walk_unit`]).
    pub(super) fn walk<T: Default + Send>(
        &self,
        threads: Threads,
        f: impl Fn(&mut T, &Walked<'_, '_>) -> Walk + Sync,
    ) -> Vec<T> {
        self.by_unit(threads, |m| {
            let mut out = T::default();
            self.walk_unit(m, &mut |w| f(&mut out, w));
            out
        })
    }

    /// What `f` gives each unit's DIEs of a `wanted` abbreviation to add to,
    /// for every unit, one after another: faster than a [`DwarfInfo::walk`]
    /// for who wants few of the DIEs, and not what encloses them.
    pub(super) fn scan<T: Default + Send>(
        &self,
        threads: Threads,
        wanted: impl Fn(&Abbrev) -> bool + Sync,
        f: impl Fn(&mut T, &Unit<'_>, &UnitMeta, &Die<'_>) + Sync,
    ) -> Vec<T> {
        self.by_unit(threads, |m| {
            let mut out = T::default();
            if let Some((unit, abbrevs)) = self.unit(m) {
                for die in unit.scan(abbrevs, &wanted) {
                    f(&mut out, &unit, m, &die);
                }
            }
            out
        })
    }
}

/// Each DIE's enclosing scope, for DIEs in namespaces, classes, and the
/// like: by unit (as the index numbers them), then by DIE.
#[derive(Debug, Default)]
pub(super) struct Parents(Vec<Vec<(u64, u64)>>);

impl Parents {
    /// The scopes of every unit's DIEs.
    pub(super) fn read(info: &DwarfInfo<'_>) -> Self {
        let index = info.index();
        let read = info.walk(Threads::Own, |out: &mut Vec<(u64, u64)>, w| {
            if let Some(p) = w.stack.last()
                && is_scope(p.tag)
            {
                out.push((w.at.0, p.at.0));
            }
            Walk::Into
        });
        let mut units = vec![Vec::new(); index.units.len()];
        for (&i, mut unit) in index.order.iter().zip(read) {
            unit.shrink_to_fit();
            units[i] = unit;
        }
        Self(units)
    }

    /// The scope the DIE at `at`, of the unit numbered `unit`, is in.
    pub(super) fn get(&self, unit: usize, at: u64) -> Option<u64> {
        // (A unit's DIEs are read in the order of their offsets.)
        let unit = self.0.get(unit)?;
        let i = unit.binary_search_by_key(&at, |d| d.0).ok()?;
        Some(unit[i].1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn balanced_work_is_in_order_on_either_threads() {
        for threads in [Threads::Pool, Threads::Own] {
            // (Costs in no order; little work, and much.)
            for scale in [1, MIN_BYTES] {
                let cost = |i: usize| (i as u64 * 7919 % 101) * scale;
                let got = balanced(threads, 1000, cost, |i| i * 3);
                assert!(got.iter().enumerate().all(|(i, &v)| v == i * 3));
                assert_eq!(got.len(), 1000);
            }
            assert!(balanced(threads, 0, |_| MIN_BYTES, |i| i).is_empty());
        }
    }
}
