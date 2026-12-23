//! Whether two places no symbol names (a string literal, a constant, a
//! compiler's table) are the same, by what is there.

use crate::side::{Side, same_place};

/// The most bytes of a string literal compared.
const TEXT: u64 = 4096;

/// Whether what is at `x` in `a` and at `y` in `b`, neither named, is the
/// same: `None` if it can't be told. `len` is how many bytes of it are used
/// (an instruction's operand's), or 1 if only its address is taken.
///
/// Only what doesn't change as the program runs is told by its contents:
///
/// - what an instruction reads: those bytes, the addresses among them by
///   what they name;
/// - a string literal, to its end;
/// - a table of addresses, or of offsets from itself (a `switch`'s), by
///   what its first entries lead to;
/// - anything else, by its first bytes, if they are alike. (If they aren't,
///   what it is isn't known, nor then whether it differs.)
pub(crate) fn alike(a: &Side<'_, '_>, x: u64, b: &Side<'_, '_>, y: u64, len: u64) -> Option<bool> {
    if !a.is_constant(x) || !b.is_constant(y) {
        return None;
    }
    if len > 1 {
        return read(a, x, b, y, len);
    }
    if let (Some(tx), Some(ty)) = (text(a, x), text(b, y)) {
        return Some(tx == ty);
    }
    if let Some(same) = addresses(a, x, b, y) {
        return Some(same);
    }
    if offsets(a, x, b, y) {
        return Some(true);
    }
    const ENOUGH: u64 = 16;
    let (bx, by) = (a.bytes(x, ENOUGH), b.bytes(y, ENOUGH));
    let telling = bx.len() as u64 == ENOUGH && bx.iter().any(|&c| c != 0);
    (telling && bx == by).then_some(true)
}

/// The `len` bytes at `x` and `y`.
fn read(a: &Side<'_, '_>, x: u64, b: &Side<'_, '_>, y: u64, len: u64) -> Option<bool> {
    let (sx, sy) = (a.slots_in(x, len), b.slots_in(y, len));
    if sx.len() != sy.len() {
        return Some(false);
    }
    if sx.is_empty() {
        let (bx, by) = (a.bytes(x, len), b.bytes(y, len));
        return (bx.len() as u64 == len && by.len() as u64 == len).then_some(bx == by);
    }
    for (p, q) in sx.iter().zip(sy) {
        if p.address - x != q.address - y {
            return Some(false);
        }
        if !same_place(&a.slot_place(p), &b.slot_place(q))? {
            return Some(false);
        }
    }
    // (The rest of what is read, beside the addresses, isn't looked at.)
    let covered: u64 = sx.iter().map(|s| u64::from(s.width)).sum();
    (covered >= len).then_some(true)
}

/// The string literal at `at`: text with a zero after it, and one before
/// it, as a compiler lays out a C string. (Rust's, without either, run on
/// into others'.)
fn text(s: &Side<'_, '_>, at: u64) -> Option<Vec<u8>> {
    let before = s.bytes(at.checked_sub(1)?, 1);
    let starts = s.section_at(at)?.address == at || before.first() == Some(&0);
    if !starts {
        return None;
    }
    let bytes = s.bytes(at, TEXT);
    let end = bytes.iter().position(|&c| c == 0)?;
    let text = std::str::from_utf8(&bytes[..end]).ok()?;
    let printable = |c: char| !c.is_control() || matches!(c, '\t' | '\n' | '\r' | '\x1b');
    (end > 0 && text.chars().all(printable)).then(|| bytes[..end].to_vec())
}

/// How many of a table's entries are looked at: a table has no size that
/// says where it ends.
const ENTRIES: u64 = 4;

/// Tables of addresses the loader writes, at `x` and `y`: whether the first
/// entries are the same places. `None` if either isn't one.
fn addresses(a: &Side<'_, '_>, x: u64, b: &Side<'_, '_>, y: u64) -> Option<bool> {
    let mut same = None;
    for i in 0..ENTRIES {
        let at = |s: &Side<'_, '_>, from: u64| {
            let place = from.checked_add(i.checked_mul(s.pointer)?)?;
            let slot = *s.slots_in(place, 1).first()?;
            Some(s.slot_place(&slot))
        };
        match (at(a, x), at(b, y)) {
            (Some(p), Some(q)) => match same_place(&p, &q) {
                Some(true) => same = Some(true),
                // (The first entry is the table's; a later one may be
                // another's.)
                Some(false) if i == 0 => return Some(false),
                _ => return same.filter(|_| i > 1),
            },
            _ => break,
        }
    }
    same
}

/// Whether there are tables of 32-bit offsets from their own start at `x`
/// and `y`, whose first entries lead to the same places in code.
fn offsets(a: &Side<'_, '_>, x: u64, b: &Side<'_, '_>, y: u64) -> bool {
    let entries = |s: &Side<'_, '_>, at: u64| -> Vec<u64> {
        s.bytes(at, 4 * ENTRIES)
            .as_chunks::<4>()
            .0
            .iter()
            .filter_map(|e| {
                let v = u32::try_from(s.word(e)).ok()?.cast_signed();
                at.checked_add_signed(i64::from(v))
            })
            .take_while(|&to| s.in_code(to))
            .collect()
    };
    let (ex, ey) = (entries(a, x), entries(b, y));
    ex.len() as u64 == ENTRIES
        && ey.len() as u64 == ENTRIES
        && ex
            .iter()
            .zip(&ey)
            .all(|(&p, &q)| same_place(&a.named(p), &b.named(q)) == Some(true))
}
