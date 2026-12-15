//! The Darwin dialect (`llvm-ar --format=darwin`, and the default for
//! Mach-O members, F48): BSD's ([`crate::bsd`]), and
//!
//! - each member's data padded with `\n` to a multiple of 8, inside its
//!   size (F46);
//! - the index always there, even without objects: `__.SYMDEF` of no
//!   symbols, 8 bytes (F44); past 4 GiB, `__.SYMDEF_64`, its words 64-bit
//!   (F45);
//! - in deterministic mode, a name's copies dated 1, 2, ... in order, so
//!   that a debug map tells them apart, and other members 0 (F14).

use alloc::collections::BTreeMap;
use alloc::vec::Vec;

use crate::Fields;
use crate::unix::{Entry, decimal};

/// The `\n`s after a member's data of `size` bytes.
pub fn member_padding(size: u64) -> u64 {
    (crate::bsd::ALIGNMENT - size % crate::bsd::ALIGNMENT) % crate::bsd::ALIGNMENT
}

/// Each member's date in deterministic mode: for a name that occurs more
/// than once, 1 for its first, 2 for its second, ...; 0 for the others.
pub fn unique_dates(entries: &[Entry<'_>]) -> Vec<u64> {
    let mut count: BTreeMap<&[u8], u64> = BTreeMap::new();
    for e in entries {
        *count.entry(e.name).or_default() += 1;
    }
    for c in count.values_mut() {
        *c = u64::from(*c > 1);
    }
    entries
        .iter()
        .map(|e| {
            count.get_mut(e.name).map_or(0, |c| {
                let d = *c;
                if d > 0 {
                    *c += 1;
                }
                d
            })
        })
        .collect()
}

/// `fields` with the date `date`.
pub fn dated(fields: &Fields, date: u64) -> Fields {
    let mut d = Vec::new();
    decimal(&mut d, date);
    Fields::new(&d, fields.uid(), fields.gid(), fields.mode()).unwrap_or(*fields)
}
