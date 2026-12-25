//! The pointers an image's data holds, as references: vtables', a global
//! offset table's, and those in place.

use super::*;

/// Where the C++ vtables in unlabeled data begin (as the Itanium ABI has
/// them: how far the object is from the whole one, zero or a little
/// negative; its type information, or zero; then its functions), so that
/// code that takes the address objects point to, the first function's, and
/// code that takes the table's own (and adds to it) refer to one object.
/// `filled`: each pointer in data, and where it goes.
pub(super) fn vtable_starts(
    b: &mut Builder,
    infos: &[Info],
    image: &turbonop_image::AnyImage<'_>,
    width: u64,
    filled: &[(u64, u64)],
    executable: &dyn Fn(u64) -> bool,
) {
    /// The farthest a base is taken to be into an object.
    const FARTHEST: u64 = 1 << 24;
    let targets: rustc_hash::FxHashMap<u64, u64> = filled.iter().copied().collect();
    let big = image.endian() == turbonop_core::Endian::Big;
    let sections = image.sections();
    // The number at `at`, sign-extended.
    let word = |at: u64| -> Option<u64> {
        let w = file_bytes_in(image, sections, at, width);
        let fold = |v: u64, x: &u8| v << 8 | u64::from(*x);
        let v = match w.len() as u64 == width && width <= 8 {
            true if big => w.iter().fold(0, fold),
            true => w.iter().rev().fold(0, fold),
            false => return None,
        };
        Some(if width == 4 {
            i64::from((v as u32).cast_signed()).cast_unsigned()
        } else {
            v
        })
    };
    for &(at, to) in filled {
        let Some(start) = at.checked_sub(2 * width).filter(|_| executable(to)) else {
            continue;
        };
        let Some(n) = b.node_at(at) else { continue };
        if infos[n as usize].unlabeled.is_none() || b.nodes()[n as usize].start > start {
            continue;
        }
        let offset = word(start).is_some_and(|v| {
            let back = v.wrapping_neg();
            back <= FARTHEST && back.is_multiple_of(width)
        });
        let info = start + width;
        let info = match targets.get(&info) {
            Some(&t) => !executable(t),
            None => word(info) == Some(0),
        };
        if offset && info && !targets.contains_key(&start) {
            b.begins(at, start);
        }
    }
}

/// An ELF image's GOT entries (`.got`'s, `.got2`'s, and an object's `.toc`'s words), each one's target (its
/// relocation's, or the word itself, in place: a static image's), for
/// code that loads them (see [`Builder::through`]).
pub(super) fn got_entries(
    b: &mut Builder,
    image: &turbonop_image::AnyImage<'_>,
    model: &Model,
    slots: &[turbonop_image::PointerSlot],
) {
    if image.format() != turbonop_image::Format::Elf {
        return;
    }
    let width = u64::from(image.arch().pointer_size().unwrap_or(8));
    let big = image.endian() == turbonop_core::Endian::Big;
    let relocated: rustc_hash::FxHashMap<u64, u64> = slots
        .iter()
        .filter_map(|s| Some((s.address, s.target?)))
        .collect();
    // (32-bit PowerPC's PIC code's entries are `.got2`'s.)
    for s in model
        .sections
        .iter()
        .filter(|s| matches!(s.name.as_str(), ".got" | ".got2" | ".toc"))
    {
        let data = file_bytes(image, s.addr, s.size.file.min(s.size.vm.max(s.size.file)));
        for (i, w) in data.chunks_exact(width as usize).enumerate() {
            let slot = s.addr.saturating_add(i as u64 * width);
            let word = if big {
                w.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            } else {
                w.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            };
            // (MIPS's local entries hold pages' addresses, the first page's
            // too: no node's.)
            if let Some(to) = relocated
                .get(&slot)
                .copied()
                .or((word != 0).then_some(word))
            {
                b.through(slot, to);
            }
        }
    }
}

/// The slots of `words` that hold the start of one of `nodes`: pointers,
/// whether or not a symbol names the data they are in.
pub(super) fn word_slots(words: &[(u64, u64)], nodes: &[(Node, Info)]) -> Vec<u64> {
    if words.is_empty() {
        return Vec::new();
    }
    let starts: rustc_hash::FxHashSet<u64> = nodes.iter().map(|(n, _)| n.start).collect();
    words
        .iter()
        .filter(|w| starts.contains(&w.1))
        .map(|w| w.0)
        .collect()
}

/// `words` as pointers: those that are a node's start, or in unlabeled data
/// (which has pointers of its own, and so is no number's likely value).
pub(super) fn word_edges(b: &mut Builder, infos: &[Info], words: &[(u64, u64)]) {
    for &(slot, to) in words {
        if let Some(n) = b.node_at(to)
            && (b.nodes()[n as usize].start == to || infos[n as usize].unlabeled.is_some())
        {
            pointer_edge(b, slot, to);
        }
    }
}

/// A pointer at `slot` to `to`: an address code takes, or data's pointer.
pub(super) fn pointer_edge(b: &mut Builder, slot: u64, to: u64) {
    let in_code = b.node_at(slot).is_some_and(|f| b.nodes()[f as usize].code);
    b.edge_at(
        slot,
        to,
        if in_code {
            Edge::Address
        } else {
            Edge::Pointer
        },
    );
}
