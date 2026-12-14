//! The function table (`.pdata`), in order of address.

use super::Image;
use crate::address::Rva;
use crate::index::{ChunkId, FileId, SymbolId};
use crate::layout::{ChunkKind, Target};
use crate::resolve::FileKind;

/// A function table (`.pdata`'s bytes, entries of `entry` bytes: 12 on
/// x64, 8 on ARM64) sorted by function, as the loader searches it: its
/// entries by their functions' addresses, the empty ones (zeros) dropped
/// and the room they leave at the end zeros.
pub(super) fn sort_function_table(bytes: &mut [u8], entry: usize) {
    if entry == 8 {
        sort_entries::<8>(bytes);
    } else {
        sort_entries::<12>(bytes);
    }
}

fn sort_entries<const N: usize>(bytes: &mut [u8]) {
    let mut entries: Vec<[u8; N]> = bytes
        .as_chunks::<N>()
        .0
        .iter()
        .copied()
        .filter(|e| e != &[0u8; N])
        .collect();
    entries.sort_by_key(|e| u32::from_le_bytes([e[0], e[1], e[2], e[3]]));
    let n = entries.len() * N;
    for (dst, e) in bytes.as_chunks_mut::<N>().0.iter_mut().zip(&entries) {
        *dst = *e;
    }
    bytes[n..].fill(0);
}

/// Where [`sort_function_table`] puts each entry of the table `bytes`
/// (by its index before; an empty entry, dropped, where it was).
fn function_table_order(bytes: &[u8], entry: usize) -> Vec<u32> {
    if entry == 8 {
        entries_order::<8>(bytes)
    } else {
        entries_order::<12>(bytes)
    }
}

fn entries_order<const N: usize>(bytes: &[u8]) -> Vec<u32> {
    let entries = bytes.as_chunks::<N>().0;
    let mut kept: Vec<u32> = (0..crate::n32(entries.len()))
        .filter(|&e| entries[e as usize] != [0u8; N])
        .collect();
    kept.sort_by_key(|&e| {
        let x = &entries[e as usize];
        u32::from_le_bytes([x[0], x[1], x[2], x[3]])
    });
    let mut to: Vec<u32> = (0..crate::n32(entries.len())).collect();
    for (j, &e) in kept.iter().enumerate() {
        to[e as usize] = crate::n32(j);
    }
    to
}

impl<'a> Image<'a> {
    /// The first object (in the image's order) with a `.pdata` section
    /// whose entries' functions aren't in ascending order in the image
    /// (each after the last; the same one twice isn't): link.exe's
    /// LNK1223, on x64 and ARM64. (Each section on its own: one object's
    /// sections needn't be in order among them.)
    pub fn unordered_function_table(&self) -> Option<FileId> {
        let stretches: Vec<&[ChunkId]> = (self.l.sections.iter())
            .flat_map(|sec| sec.chunks.chunks(1 << 14))
            .collect();
        turbonop_par::map(&stretches, 1, |chunks| self.unordered_among(chunks))
            .into_iter()
            .flatten()
            .next()
    }

    /// [`Self::unordered_function_table`], of these chunks alone.
    fn unordered_among(&self, chunks: &[ChunkId]) -> Option<FileId> {
        let entry = self.function_entry();
        // (One list's room, section to section.)
        let mut begins: Vec<(u32, Rva)> = Vec::new();
        for &c in chunks {
            let ChunkKind::Input(f, s) = self.l.chunks[c].kind else {
                continue;
            };
            let FileKind::Object { object, .. } = &self.r.files[f].kind else {
                continue;
            };
            let input = &object.sections[s];
            if input.name(object) != b".pdata" {
                continue;
            }
            let input_data = input.data(object);
            begins.clear();
            begins.extend(
                input
                    .relocations(object)
                    .iter()
                    .filter(|rel| rel.virtual_address.get() % entry == 0)
                    .filter_map(|rel| match self.symbol(f, SymbolId::of(rel)) {
                        // (With the addend: clang's functions of a named
                        // section are entries against its section symbol.)
                        Target::Rva(t) => {
                            let at = rel.virtual_address.get();
                            let addend = usize::try_from(at)
                                .ok()
                                .and_then(|at| turbonop_core::u32_le_at(input_data, at))
                                .unwrap_or(0);
                            Some((at, t.wrapping_add(addend)))
                        }
                        _ => None,
                    }),
            );
            begins.sort_unstable_by_key(|&(at, _)| at);
            if begins.windows(2).any(|w| w[1].1 <= w[0].1) {
                return Some(f);
            }
        }
        None
    }

    /// The size of a function table (`.pdata`) entry.
    pub(crate) fn function_entry(&self) -> u32 {
        self.r.config.target_machine().function_entry_size()
    }

    /// Where an address in the function table (`.pdata`) ends up once the
    /// table is sorted (its entries are, once relocated): the address in
    /// the same entry, wherever the entry goes. Others are as they are.
    pub(crate) fn function_table_moves(&self) -> impl Fn(Rva) -> Rva + Sync + '_ {
        let table = self.l.function_table();
        let entry = self.function_entry();
        let moved: Vec<u32> = table.map_or_else(Vec::new, |(i, rva, size)| {
            let bytes = self.section_bytes(&self.l.sections[i], rva, rva + size);
            function_table_order(&bytes, entry as usize)
        });
        move |at: Rva| -> Rva {
            match table {
                Some((_, rva, size)) if (rva..rva + size).contains(&at) => {
                    let (e, within) = ((at - rva) / entry, (at - rva) % entry);
                    moved
                        .get(e as usize)
                        .map_or(at, |&to| rva + entry * to + within)
                }
                _ => at,
            }
        }
    }

    /// `/DEBUGTYPE:PDATA`'s streams: a copy of the function table (the
    /// image's `.pdata`, sorted), and of the unwind information (the
    /// `.xdata` sections' place, up to what comes after them); each a copy
    /// of nothing if the image has none.
    pub fn debug_pdata(&self) -> (Vec<u8>, Vec<u8>) {
        let pdata = self.l.function_table().map(|(i, rva, size)| {
            let mut bytes = self.section_bytes(&self.l.sections[i], rva, rva + size);
            sort_function_table(&mut bytes, self.function_entry() as usize);
            self.debug_copy(rva, &bytes)
        });
        let xdata = self.l.sections.iter().find_map(|sec| {
            let (_, chunks) = sec.groups.iter().find(|(g, _)| g == b".xdata")?;
            let placed = chunks.iter().map(|&c| &self.l.chunks[c]);
            let from = placed.clone().map(|c| c.rva).min()?;
            let last = placed.map(|c| c.rva + c.size).max()?;
            let after = sec.chunks.iter().map(|&c| self.l.chunks[c].rva);
            let to = after.filter(|&rva| rva >= last).min().unwrap_or(last);
            Some(self.debug_copy(from, &self.section_bytes(sec, from, to)))
        });
        let nothing = || self.debug_copy(Rva::ZERO, &[]);
        (pdata.unwrap_or_else(nothing), xdata.unwrap_or_else(nothing))
    }
}
