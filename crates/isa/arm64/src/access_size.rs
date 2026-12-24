//! How much memory a load or store accesses, from its word: the fields of
//! the "Loads and Stores" encoding group, as the Arm ARM lays them out.

/// The bytes the load or store `word` accesses, if it is one whose size is
/// fixed by its word. None for prefetches, tags, SVE and SME (whose vectors'
/// length the processor chooses), and the newer groups not listed here.
pub(crate) fn access_size(word: u32) -> Option<u32> {
    let bits = |at: u32, width: u32| word >> at & ((1 << width) - 1);
    let bit = |at: u32| bits(at, 1);
    if bit(27) == 0 || bit(25) != 0 {
        return None;
    }
    let (size, vector) = (bits(30, 2), bit(26) == 1);
    match (bits(27, 3), vector) {
        (0b001, true) if bit(31) == 0 => structures(word),
        // Exclusive, ordered, compare and swap; and those of a pair.
        (0b001, false) if bit(24) == 0 => Some(match (bit(23), bit(21)) {
            (0, 1) => 8 << bit(30),
            _ => 1 << size,
        }),
        // From a literal (`ldrsw` too; not `prfm`).
        (0b011, false) if bit(24) == 0 => [Some(4), Some(8), Some(4), None][size as usize],
        (0b011, true) if bit(24) == 0 && size < 3 => Some(4 << size),
        // `ldapur` and its like (the others there are tags' and new).
        (0b011, false) if bit(21) == 0 && bits(10, 2) == 0 => Some(1 << size),
        // Pairs (`ldpsw`; `stgp`, two registers and their tags; and 3,
        // `ldtp` and its like, of `x` or `q` registers).
        (0b101, false) => Some(match (size, bit(22)) {
            (0, _) | (1, 1) => 8,
            _ => 16,
        }),
        (0b101, true) => Some(8 << size.min(2)),
        (0b111, _) => one_register(word, size, vector),
        _ => None,
    }
}

/// Of one register, `size` its field: at an offset, or atomically.
fn one_register(word: u32, size: u32, vector: bool) -> Option<u32> {
    let bits = |at: u32, width: u32| word >> at & ((1 << width) - 1);
    let (unsigned_offset, form) = (bits(24, 1) == 1, bits(10, 2));
    let special = !unsigned_offset && bits(21, 1) == 1;
    if special && form == 0 {
        // Atomics (floating-point ones are new); 64 bytes at once (`ld64b`);
        // the others there of a pair of system registers' kind are new.
        let new = bits(15, 1) == 1 && matches!(bits(12, 3), 1 | 2 | 3 | 5);
        return match (vector, new) {
            (true, _) => None,
            (false, false) => Some(1 << size),
            (false, true) => (size == 3).then_some(64),
        };
    }
    if special && form & 1 == 1 {
        // `ldraa`, `ldrab`.
        return (!vector && size == 3).then_some(8);
    }
    if vector {
        return match (bits(23, 1), size) {
            (0, _) => Some(1 << size),
            (_, 0) => Some(16),
            _ => None,
        };
    }
    // (`prfm`.)
    (size != 3 || bits(22, 2) != 2).then_some(1 << size)
}

/// `ld1` to `ld4`, `st1` to `st4`: whole registers, or one element of each.
fn structures(word: u32) -> Option<u32> {
    let bits = |at: u32, width: u32| word >> at & ((1 << width) - 1);
    if bits(24, 1) == 0 {
        let registers = match bits(12, 4) {
            0b0000 | 0b0010 => 4,
            0b0100 | 0b0110 => 3,
            0b1000 | 0b1010 => 2,
            0b0111 => 1,
            _ => return None,
        };
        return Some(registers * (8 << bits(30, 1)));
    }
    let registers = (bits(13, 1) << 1 | bits(21, 1)) + 1;
    let element = match bits(14, 2) {
        0 => 1,
        1 => 2,
        2 if bits(10, 1) == 1 => 8,
        2 => 4,
        // (One element, to all of a register's.)
        _ => 1 << bits(10, 2),
    };
    Some(registers * element)
}
