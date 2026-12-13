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

/// [`shuffle`], keeping what `placement` asks: each block it glues
/// followed by the next, and the block it puts last (with its unit) last.
pub fn shuffle_placed(function: &Function, placement: &Placement, seed: u64) -> Vec<usize> {
    // The units that move: pinned regions, and single blocks.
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
    // (The unit that must end the function, out of the shuffle.)
    let last = placement
        .last
        .and_then(|b| units.iter().position(|u| u.contains(&b)))
        .filter(|&k| k > 0)
        .map(|k| units.remove(k));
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
    units.extend(last);
    units.into_iter().flatten().collect()
}
