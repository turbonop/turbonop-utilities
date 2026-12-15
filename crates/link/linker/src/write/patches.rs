//! What relocations change in a section, as lists of patches: for the PDB's
//! symbol records.

use super::Image;
use crate::address::Rva;
use crate::index::{FileId, SectionId, SymbolId};
use crate::layout::Target;
use crate::resolve::FileKind;
use turbonop_codeview::lines::subsection;
use turbonop_codeview::symbols::kind;

/// Whether one of `ranges` (in order, apart) has `at`.
fn holds(ranges: &[std::ops::Range<usize>], at: usize) -> bool {
    let i = ranges.partition_point(|r| r.end <= at);
    ranges.get(i).is_some_and(|r| r.contains(&at))
}

/// A patch, what a relocation changes: (offset, length, the bytes).
pub type Patch = (u32, u8, [u8; 8]);

/// A section's patches, by offset, not overlapping (its run of a list of
/// many sections').
#[derive(Clone, Copy, Debug)]
pub struct PatchList<'a>(pub &'a [Patch]);

impl PatchList<'_> {
    /// Applies the patches to `dst`, a copy of the section's bytes from
    /// `from`.
    pub fn apply(&self, from: usize, dst: &mut [u8]) {
        self.apply_at(self.first_after(from), from, dst);
    }

    /// The first patch that ends after `from`.
    pub fn first_after(&self, from: usize) -> usize {
        self.0
            .partition_point(|&(o, n, _)| (o as usize + usize::from(n)) <= from)
    }

    /// [`Self::apply`], for copies taken in order (each one's `from` at or
    /// after the last one's): `next`, the first patch that ends after the
    /// last copy's start ([`Self::first_after`] it, at first), moves on
    /// past those that end before this one, and is kept for the next.
    pub fn apply_in_order(&self, next: &std::cell::Cell<usize>, from: usize, dst: &mut [u8]) {
        let mut first = next.get();
        while self
            .0
            .get(first)
            .is_some_and(|&(o, n, _)| (o as usize + usize::from(n)) <= from)
        {
            first += 1;
        }
        next.set(first);
        self.apply_at(first, from, dst);
    }

    /// The patches from the `first` on applied to `dst`, a copy from `from`.
    fn apply_at(&self, first: usize, from: usize, dst: &mut [u8]) {
        let end = from + dst.len();
        for &(o, n, bytes) in &self.0[first..] {
            let o = o as usize;
            if o >= end {
                break;
            }
            for (k, &b) in bytes[..usize::from(n)].iter().enumerate() {
                if let Some(d) = (o + k).checked_sub(from).and_then(|i| dst.get_mut(i)) {
                    *d = b;
                }
            }
        }
    }

    /// Whether any patch is in `range` of the section.
    pub fn any_in(&self, range: std::ops::Range<usize>) -> bool {
        let first = self
            .0
            .partition_point(|&(o, n, _)| (o as usize + usize::from(n)) <= range.start);
        self.0
            .get(first)
            .is_some_and(|&(o, _, _)| (o as usize) < range.end)
    }
}

impl<'a> Image<'a> {
    /// Input section `s` of file `f` with its relocations applied (for
    /// debug information: `SECREL` and `SECTION` give a symbol's place in
    /// the image's sections); a relocation to a symbol not in the image
    /// leaves its field as it was.
    pub fn relocated(&self, f: FileId, s: SectionId) -> Vec<u8> {
        let FileKind::Object { object, .. } = &self.r.files[f].kind else {
            return Vec::new();
        };
        let sec = &object.sections[s];
        let data = sec.data(object);
        let mut out = data.to_vec();
        // (A SECREL in a thread-local's record, S_LTHREAD32 or S_GTHREAD32,
        // is its offset in the TLS template, as in code; in any other
        // record, as link.exe writes it, its offset in its section: the
        // TLS template's own symbols, `_tls_start`, are data.)
        let thread = if sec.name(object).starts_with(b".debug$S") {
            Self::thread_records(data)
        } else {
            Vec::new()
        };
        let secrel = self.relocator.types.secrel();
        for rel in sec.relocations(object) {
            let at = rel.virtual_address.get() as usize;
            let target = self.symbol(f, SymbolId::of(rel));
            if rel.kind.get() == secrel
                && !holds(&thread, at)
                && let Target::Rva(rva) = target
                && let Some(field) = out.get_mut(at..at + 4)
            {
                let old = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
                let v = old.wrapping_add(self.section_offset(rva).1);
                field.copy_from_slice(&v.to_le_bytes());
                continue;
            }
            let _ = self.relocate(&mut out, at, rel.kind.get(), target, Rva::ZERO);
        }
        out
    }

    /// What [`Image::relocated`] changes in input section `s` of file `f`,
    /// as patches (the section itself not copied): for each relocation,
    /// the bytes of its field it changes, added to `patches` (a list of many
    /// sections' patches, each section's a run of it). Applied to a copy of
    /// any part of the section ([`PatchList::apply`]), that part as
    /// `relocated` gives it.
    pub fn relocation_patches_into(&self, f: FileId, s: SectionId, patches: &mut Vec<Patch>) {
        let FileKind::Object { object, .. } = &self.r.files[f].kind else {
            return;
        };
        let sec = &object.sections[s];
        let data = sec.data(object);
        let relocations = sec.relocations(object);
        // (The thread-local records matter only to a SECREL to the TLS
        // template: elsewhere, its offset in its section either way. Found
        // only then, as they need every record read.)
        let debug_s = sec.name(object).starts_with(b".debug$S");
        let thread = std::cell::OnceCell::new();
        let in_thread_record =
            |at: usize| holds(thread.get_or_init(|| Self::thread_records(data)), at);
        let tls = self.relocator.tls;
        let secrel = self.relocator.types.secrel();
        // (Past the last changed byte. While no field starts before it, as
        // is usual, the bytes changed go straight into the patches.)
        let mut end = 0usize;
        // (Room for one patch per two relocations: a symbols section's come
        // in pairs, SECREL and SECTION, whose 6 bytes make one patch.)
        patches.reserve(relocations.len().div_ceil(2));
        // (This section's patches: those from here on.)
        let start = patches.len();
        // (Byte `b` at `o`, after every patch's bytes: joined to the last
        // patch if it follows it and has room.)
        let put = |patches: &mut Vec<Patch>, o: u32, b: u8| match patches[start..].last_mut() {
            Some((at, n, bytes)) if *at + u32::from(*n) - 1 == o => {
                bytes[usize::from(*n) - 1] = b;
            }
            Some((at, n, bytes)) if *at + u32::from(*n) == o && *n < 8 => {
                bytes[usize::from(*n)] = b;
                *n += 1;
            }
            _ => {
                let mut bytes = [0u8; 8];
                bytes[0] = b;
                patches.push((o, 1, bytes));
            }
        };
        for rel in relocations {
            let at = rel.virtual_address.get() as usize;
            let Some(len) = data.len().checked_sub(at).filter(|&n| n > 0) else {
                continue;
            };
            let w = len.min(8);
            // The field's bytes in the object.
            let mut field = [0u8; 8];
            field[..w].copy_from_slice(&data[at..at + w]);
            if at < end {
                // (Out of order, or a field relocated twice, the second
                // relocation applied to the first's result: the section
                // relocated whole, and what differs.)
                patches.truncate(start);
                let relocated = self.relocated(f, s);
                for (o, (&new, &old)) in relocated.iter().zip(data).enumerate() {
                    if new != old {
                        put(patches, crate::n32(o), new);
                    }
                }
                return;
            }
            let before = field;
            let target = self.symbol(f, SymbolId::of(rel));
            if rel.kind.get() == secrel
                && let Target::Rva(rva) = target
                && w >= 4
                && !(debug_s
                    && tls.is_some_and(|(lo, hi)| rva >= lo && rva < hi)
                    && in_thread_record(at))
            {
                let old = u32::from_le_bytes([field[0], field[1], field[2], field[3]]);
                let v = old.wrapping_add(self.section_offset(rva).1);
                field[..4].copy_from_slice(&v.to_le_bytes());
            } else {
                // (At 0 of the field's copy, its place the same: `rva` is
                // the field's offset in the section, where `relocated`
                // gives 0 and `at`.)
                let _ = self.relocate(
                    &mut field[..w],
                    0,
                    rel.kind.get(),
                    target,
                    Rva::new(crate::n32(at)),
                );
            }
            for k in 0..w {
                if field[k] != before[k] {
                    end = at + k + 1;
                    put(patches, crate::n32(at + k), field[k]);
                }
            }
        }
    }

    /// The byte ranges of a `.debug$S` section's thread-local records
    /// (S_LTHREAD32, S_GTHREAD32) in its symbol subsections.
    pub(crate) fn thread_records(data: &[u8]) -> Vec<std::ops::Range<usize>> {
        let mut out = Vec::new();
        let u32_at = |o: usize| {
            data.get(o..o + 4)
                .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) as usize)
        };
        // (A signature, then subsections: kind, length, contents, each on 4.)
        let mut at = 4;
        while let (Some(kind), Some(len)) = (u32_at(at), u32_at(at + 4)) {
            let (start, end) = (at + 8, (at + 8).saturating_add(len).min(data.len()));
            if kind == subsection::DEBUG_S_SYMBOLS as usize {
                let mut r = start;
                while r + 4 <= end {
                    let size = usize::from(u16::from_le_bytes([data[r], data[r + 1]]));
                    let rec = u16::from_le_bytes([data[r + 2], data[r + 3]]);
                    if matches!(rec, kind::S_LTHREAD32 | kind::S_GTHREAD32) {
                        out.push(r..(r + 2 + size).min(end));
                    }
                    r += 2 + size;
                }
            }
            at = (end + 3) & !3;
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A `.debug$S` section: the signature, then a symbols subsection of
    /// `records` (kind, payload), each record's length its kind and payload.
    fn debug_s(records: &[(u16, &[u8])]) -> Vec<u8> {
        let mut symbols = Vec::new();
        for (kind, payload) in records {
            let len = u16::try_from(2 + payload.len()).unwrap();
            symbols.extend_from_slice(&len.to_le_bytes());
            symbols.extend_from_slice(&kind.to_le_bytes());
            symbols.extend_from_slice(payload);
        }
        let mut out = 4u32.to_le_bytes().to_vec();
        out.extend_from_slice(&0xF1u32.to_le_bytes());
        out.extend_from_slice(&u32::try_from(symbols.len()).unwrap().to_le_bytes());
        out.extend_from_slice(&symbols);
        out
    }

    #[test]
    fn only_thread_locals_records_take_tls_template_offsets() {
        // S_GDATA32 _tls_start (type, offset, section, name), then
        // S_LTHREAD32 tl_a, then S_GDATA32 again: only the middle record
        // is a thread-local's (its SECREL from the TLS template's start).
        let data: &[u8] = &[0x70, 0, 0, 0, 0, 0, 0, 0, 2, 0, b'x', 0];
        let s = debug_s(&[(0x110D, data), (0x1113, data), (0x110D, data)]);
        let ranges = Image::thread_records(&s);
        let record = 2 + 2 + data.len();
        assert_eq!(ranges.len(), 1);
        assert_eq!(ranges[0], 12 + record..12 + 2 * record);
        // A field of the S_LTHREAD32 is in it; the S_GDATA32s' aren't.
        assert!(ranges[0].contains(&(12 + record + 8)));
        assert!(!ranges[0].contains(&(12 + 8)));
        assert!(!ranges[0].contains(&(12 + 2 * record + 8)));
        // In another kind of subsection (lines, 0xF2), none.
        let mut lines = s.clone();
        lines[4] = 0xF2;
        assert!(Image::thread_records(&lines).is_empty());
    }

    /// Patches applied to copies taken in order are those applied to each
    /// copy alone (a patch across two copies, in both).
    #[test]
    fn patches_in_order_are_patches() {
        let patches: Vec<Patch> = (0..40u32)
            .map(|k| {
                (
                    k * 7 + 3,
                    if k % 3 == 0 { 8 } else { 4 },
                    [u8::try_from(k).unwrap() + 1; 8],
                )
            })
            .collect();
        let patches = PatchList(&patches);
        let section: Vec<u8> = vec![0; 300];
        let pieces = [
            (0, 5),
            (5, 13),
            (13, 14),
            (30, 70),
            (70, 71),
            (100, 260),
            (260, 300),
        ];
        for start in [0usize, 5, 30] {
            let next = std::cell::Cell::new(patches.first_after(start));
            for &(a, b) in pieces.iter().filter(|p| p.0 >= start) {
                let mut alone = section[a..b].to_vec();
                patches.apply(a, &mut alone);
                let mut in_order = section[a..b].to_vec();
                patches.apply_in_order(&next, a, &mut in_order);
                assert_eq!(alone, in_order, "{a}..{b} from {start}");
            }
        }
    }
}
