//! Virtual function tables nothing names: of a stripped image, without type
//! information (`/GR-`, `-fno-rtti`). A constructor stores its class's
//! table's address in the object, so an address of functions' addresses, one
//! after another in constant data, that code stores is likely a table's; so
//! is one that data holds, as an object initialized in the image does. (C
//! programs' structures of functions, which look alike, are found too.)

use turbonop_hash::{Map, Set};
use turbonop_image::{AnyImage, Arch, ImageView, PointerSlot, ThumbCode};
use turbonop_isa_code::Mode;

use super::itanium::{Word, Words};
use super::{At, Slot, Span, Vtable, section_of};

/// The addresses the code of `pieces` (where each is, and its bytes)
/// stores, or takes otherwise: each, and whether it is stored.
pub(super) fn addresses(
    image: &AnyImage<'_>,
    mode: Mode,
    pieces: &[(u64, &[u8])],
    slots: &[PointerSlot],
) -> Vec<(u64, bool)> {
    let arch = image.arch();
    // (A PE image's addresses are from its base, which its code's constants
    // hold too.)
    let (start, bias) = match image.pe() {
        Some(_) => (Some(0), image.image_base()),
        None => (None, 0),
    };
    // What position-independent code loads an address from.
    let tables: Vec<(u64, u64)> = image
        .sections()
        .iter()
        .filter(|s| s.name.starts_with(b".got") || s.name.ends_with(b"__got"))
        .map(|s| (s.address, s.vm_size))
        .collect();
    let got = |at: u64| {
        let within = |&(from, size): &(u64, u64)| at >= from && at - from < size;
        let i = slots.binary_search_by_key(&at, |s| s.address).ok()?;
        slots[i].target.filter(|_| tables.iter().any(within))
    };
    let thumb = (arch == Arch::Arm).then(|| ThumbCode::of(image));
    let found = turbonop_par::map(pieces, 256, |&(at, code)| {
        let memory = turbonop_xref::Memory {
            got: &got,
            literal: &|_| None,
        };
        let (mut refs, mut stored) = (Vec::new(), Vec::new());
        turbonop_xref::scan_stores(
            arch,
            mode,
            code,
            thumb.as_ref().map_or(at, |t| t.entry(at)),
            start,
            bias,
            &memory,
            &mut refs,
            &mut stored,
        );
        let taken = refs
            .iter()
            .filter(|r| r.via == turbonop_xref::Via::AddressOf)
            .map(|r| (r.to, false));
        taken
            .chain(stored.into_iter().map(|to| (to, true)))
            .collect::<Vec<_>>()
    });
    let mut out: Vec<(u64, bool)> = found.into_iter().flatten().collect();
    out.sort_unstable();
    out.dedup();
    out
}

/// What may be a table.
struct Candidate {
    start: u64,
    /// Whether code stores its address (else only data has it).
    by_code: bool,
    /// Whether it has what the Itanium ABI puts before one.
    headed: bool,
}

/// The tables among what code stores (`addresses`' answer) and data points
/// to, but those of
/// `known`, and what a symbol names. Each ends before the next address
/// anything takes: code, or `pointers` (data's: where each is, and to what).
#[allow(clippy::too_many_arguments)]
pub(super) fn tables(
    addresses: &[(u64, bool)],
    known: &[Vtable],
    pointers: &[(u64, u64)],
    at: &At<'_>,
    sections: &[(String, Span)],
    constant: &dyn Fn(u64) -> bool,
    words: &Words<'_>,
    shown: &dyn Fn(u64) -> u64,
    pe: bool,
) -> Vec<Vtable> {
    let width = u64::from(words.width);
    let known: Set<u64> = known.iter().map(|t| t.rva).collect();
    let mut taken: Vec<u64> = addresses
        .iter()
        .map(|a| a.0)
        .chain(pointers.iter().map(|p| p.1))
        .collect();
    taken.sort_unstable();
    taken.dedup();
    let function = |here: u64| match words.word(here, sections)? {
        // (One a stripped image doesn't say is a function, a leaf with no
        // unwind data, is one all the same: named as those found are.)
        Word::Code(target) => {
            let names = at.code(target);
            let names = if names.is_empty() {
                [format!("sub_{:x}", shown(target))].into()
            } else {
                names
            };
            Some((target, names))
        }
        Word::Import(name) => Some((0, [name].into())),
        _ => None,
    };
    // The Itanium ABI's table without type information: after the offset to
    // the whole object, and null.
    let headed = |start: u64| {
        let value = |back: u64| match words.word(start.checked_sub(back)?, sections)? {
            Word::Value(v) => Some(v),
            _ => None,
        };
        value(width) == Some(0) && value(2 * width).is_some_and(|v| v <= 0 && v % 4 == 0)
    };
    // What code stores, and what data points to (an object initialized in
    // the image does, to its table).
    let mut held: Map<u64, bool> = pointers.iter().map(|p| (p.1, false)).collect();
    held.extend(addresses.iter().filter(|a| a.1).copied());
    let mut held: Vec<(u64, bool)> = held.into_iter().collect();
    held.sort_unstable();
    let candidates: Vec<Candidate> = held
        .into_iter()
        .filter(|&(start, _)| {
            start % width == 0
                && !known.contains(&start)
                && constant(start)
                && at.symbols(start).next().is_none()
                // (Its first an import's: an address of imports, more likely.)
                && function(start).is_some_and(|(target, _)| target != 0)
        })
        .map(|(start, by_code)| Candidate {
            start,
            by_code,
            headed: headed(start),
        })
        .collect();
    // (A PE image may be of either ABI: MinGW's of the Itanium one, whose
    // tables all have that.)
    let of_itanium = candidates.iter().filter(|c| c.headed).count();
    let msvc = pe && 2 * of_itanium <= candidates.len();
    let mut out = Vec::new();
    for Candidate {
        start,
        by_code,
        headed,
    } in candidates
    {
        if !msvc && !headed {
            continue;
        }
        let end = taken.get(taken.partition_point(|&a| a <= start));
        let end = end.copied().unwrap_or(u64::MAX);
        let mut slots = Vec::new();
        let mut here = start;
        while here < end
            && let Some((target, names)) = function(here)
        {
            slots.push(Slot {
                offset: here - start,
                target,
                names,
                own: [].into(),
            });
            let Some(next) = here.checked_add(width) else {
                break;
            };
            here = next;
        }
        // (Data's pointer to one function's address is as likely only that.)
        if !by_code && !headed && slots.len() < 2 {
            continue;
        }
        out.push(Vtable {
            name: format!("vtable_{:x}", shown(start)),
            aliases: Vec::new(),
            class: String::new(),
            for_base: None,
            rva: start,
            section: section_of(sections, start).map_or_else(String::new, |(n, _)| n.clone()),
            sized: false,
            by_rtti: false,
            by_use: true,
            object: None,
            slots,
        });
    }
    out
}
