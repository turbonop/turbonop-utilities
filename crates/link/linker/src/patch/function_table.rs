//! The last image's function table (`.pdata`), with the changed objects'
//! entries.

use super::Declined;
use crate::address::Rva;

/// Writes into the last image's `.pdata` (`pdata`: its bytes, as large as
/// the section may be, sorted by function) the changed objects' entries
/// (`entries`): every old entry for a function in their code as it was
/// (`owned`: its places, RVA and size) left out, theirs put in, the table
/// sorted again (as long as it is now, the rest of the old one cleared).
/// How many entries it has now.
pub(super) fn replace_entries(
    pdata: &mut [u8],
    entries: &[[u8; 12]],
    owned: &[(Rva, u32)],
) -> Result<usize, Declined> {
    let begin = |e: &[u8]| Rva::from_le_bytes([e[0], e[1], e[2], e[3]]);
    let table = pdata.as_chunks_mut::<12>().0;
    // (The table's entries: up to its first empty one.)
    let n = table
        .iter()
        .position(|t| begin(t) == Rva::ZERO)
        .unwrap_or(table.len());
    // (The places sorted, each entry found among them by search: a
    // changed object can have thousands, the table hundreds of thousands
    // of entries.)
    let mut places: Vec<(Rva, u32)> = owned.to_vec();
    places.sort_unstable();
    let mine = |b: Rva| {
        let i = places.partition_point(|&(at, _)| at <= b);
        i.checked_sub(1)
            .is_some_and(|i| b < places[i].0 + places[i].1.max(1))
    };
    // (The others' entries are in order already: the changed objects'
    // sorted and merged in, not the whole table sorted again.)
    let mut theirs: Vec<[u8; 12]> = entries
        .iter()
        .filter(|e| begin(*e) != Rva::ZERO)
        .copied()
        .collect();
    theirs.sort_unstable_by_key(|e| begin(e));
    let mut now: Vec<[u8; 12]> = Vec::with_capacity(n + theirs.len());
    let mut next = theirs.iter().peekable();
    for t in table[..n].iter().filter(|t| !mine(begin(*t))) {
        while let Some(e) = next.next_if(|e| begin(*e) < begin(t)) {
            now.push(*e);
        }
        now.push(*t);
    }
    now.extend(next.copied());
    if now.windows(2).any(|w| begin(&w[0]) == begin(&w[1])) {
        return Err("two .pdata entries for one function".into());
    }
    if now.len() > table.len() {
        return Err("the .pdata entries past their section".into());
    }
    table[..now.len()].copy_from_slice(&now);
    for t in &mut table[now.len()..n.max(now.len())] {
        *t = [0; 12];
    }
    Ok(now.len())
}
