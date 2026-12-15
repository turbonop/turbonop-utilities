//! A seeded random order of a function's blocks: for tests, and the
//! shuffler.

use alloc::vec::Vec;
use core::ops::Range;

use super::{Function, Placement};

/// A random order of `function`'s blocks, the same for the same `seed`:
/// the entry first (with its pinned region, if it is in one), then the
/// rest, each pinned region whole and in order, the rest one block at a
/// time, shuffled.
pub fn shuffle(function: &Function, seed: u64) -> Vec<usize> {
    shuffle_placed(function, &Placement::default(), seed)
}

/// The units of `function` that an order may move, as
/// [`shuffle_placed`] makes them: pinned regions, and single blocks, each
/// glued to the next where `placement` says; and, apart, the unit that
/// must end the function (`None` if there is none, or it is the entry's).
fn units(function: &Function, placement: &Placement) -> (Vec<Range<usize>>, Option<Range<usize>>) {
    let mut units: Vec<Range<usize>> = Vec::new();
    let mut b = 0;
    while b < function.blocks.len() {
        let unit = match function.blocks[b]
            .region
            .and_then(|r| function.regions.get(r as usize))
        {
            Some(r) if r.blocks.start == b && !r.blocks.is_empty() => r.blocks.clone(),
            _ => b..b + 1,
        };
        b = unit.end;
        match units.last_mut() {
            Some(last) if placement.glued.get(last.end - 1).copied().unwrap_or(false) => {
                last.end = unit.end;
            }
            _ => units.push(unit),
        }
    }
    let last = placement
        .last
        .and_then(|b| units.iter().position(|u| u.contains(&b)))
        .filter(|&k| k > 0)
        .map(|k| units.remove(k));
    (units, last)
}

/// How many of `function`'s units an order may put in another place,
/// keeping what `placement` asks: those after the entry's, but the one
/// that must end the function. With fewer than 2, every order
/// [`shuffle_placed`] gives is the original: the function can't reorder.
#[must_use]
pub fn movable_units(function: &Function, placement: &Placement) -> usize {
    units(function, placement).0.len().saturating_sub(1)
}

/// [`shuffle`], keeping what `placement` asks: each block it glues
/// followed by the next, and the block it puts last (with its unit) last.
/// Where the function has 2 or more [`movable_units`], the order is never
/// the original: a draw that gives it has its first two movable units
/// swapped.
pub fn shuffle_placed(function: &Function, placement: &Placement, seed: u64) -> Vec<usize> {
    let (mut units, last) = units(function, placement);
    let mut state = seed;
    let mut next = move || {
        // (SplitMix64.)
        state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };
    // (Fisher–Yates over all but the entry's unit.)
    for k in (2..units.len()).rev() {
        let j = 1 + usize::try_from(next() % k as u64).unwrap_or(0);
        units.swap(k, j);
    }
    // (A draw of the original order would move nothing: its first two
    // movable units change places instead.)
    if units.len() >= 3 && units.windows(2).all(|w| w[0].end == w[1].start) {
        units.swap(1, 2);
    }
    units.extend(last);
    units.into_iter().flatten().collect()
}
