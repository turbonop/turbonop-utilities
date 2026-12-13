//! What a field of an image holds: a relocation type's value for what it
//! points at, as the linker writes it, read both ways (the addend from the
//! bytes, given the target; the bytes, given the target and addend).

use turbonop_isa::{Part, Relation};

use crate::relocation::{Addend, Mapping};

/// Where things are in an image, for the values of its fields.
pub(crate) trait Places {
    /// The image's preferred base.
    fn base(&self) -> u64;
    /// The output section (from 1) holding `rva`, and its start.
    fn section_of(&self, rva: u32) -> Option<(u16, u32)>;
    /// The file offset of `rva`.
    fn file_offset(&self, rva: u32) -> Option<u32>;
    /// The TLS template's start and end, if the image has one: a section
    /// offset of a thread-local (in it, its end included) is from its
    /// start, wherever its groups were merged.
    fn tls(&self) -> Option<(u32, u32)>;
}

/// An ARM64 page: 4 KB.
pub(crate) const PAGE: i64 = 0x1000;

/// What a field of `mapping`'s type at `site` holds when it points at
/// `target` plus `addend` (its point), as its [`Addend`] reads and writes
/// it: `None` for a type an image can't hold. A section's offset and
/// number are the target's section's.
///
/// - little-endian fields: the address, RVA, section offset, or section
///   number; a PC-relative one, from the field's end and `after` bytes;
/// - ARM64's branches and `ADR`: the distance from the instruction, in
///   bytes;
/// - `ADRP` (`Part::Page`): the distance in pages, from the instruction's
///   page to the point's;
/// - the 12-bit offsets (`Part::PageOffset`): the point's offset in its
///   page, in bytes; a section offset's bits (`Part::Bits`), those bits.
pub(crate) fn field_value(
    mapping: &Mapping,
    target: u32,
    addend: i64,
    site: u32,
    places: &impl Places,
) -> Option<i64> {
    let site = i64::from(site);
    let point = i64::from(target).wrapping_add(addend);
    let section_start = || -> Option<i64> {
        if let Some((start, end)) = places.tls()
            && (start..=end).contains(&target)
        {
            return Some(i64::from(start));
        }
        let (_, start) = places.section_of(target)?;
        Some(i64::from(start))
    };
    Some(match (mapping.relation, mapping.part, mapping.addend) {
        // (PC-relative: from the end of the field, and `after` bytes more.)
        (Relation::Address, _, Addend::Little(width)) => match mapping.after {
            Some(after) => point - (site + i64::from(width) + i64::from(after)),
            // (A base above 2^63, a kernel image's, wraps as the address
            // arithmetic does.)
            // (A 32-bit address holds its low half, as the loader
            // relocates it: a 64-bit image's base may be above 4 GB.)
            None => in_width(
                i64::from_le_bytes(places.base().to_le_bytes()).wrapping_add(point),
                u32::from(width),
            ),
        },
        (Relation::ImageRelative, _, Addend::Little(_)) => point,
        // (SECREL7's bits too: the field's width keeps them.)
        (Relation::SectionRelative, _, Addend::Little(_)) => point - section_start()?,
        (Relation::SectionIndex, _, Addend::Little(_)) => {
            i64::from(places.section_of(target)?.0) + addend
        }
        (
            Relation::Address,
            Part::Whole,
            Addend::Branch26 | Addend::Branch19 | Addend::Branch14 | Addend::Adr21,
        ) => point - site,
        (Relation::Address, Part::Page, Addend::Adr21) => {
            point.div_euclid(PAGE) - site.div_euclid(PAGE)
        }
        (Relation::Address, Part::PageOffset, Addend::Low12 { .. }) => point.rem_euclid(PAGE),
        (Relation::SectionRelative, Part::Bits { shift, width, .. }, Addend::Low12 { .. }) => {
            ((point - section_start()?) >> shift) & ((1i64 << width) - 1)
        }
        _ => return None,
    })
}

/// `value`'s low `width` bytes, sign-extended: what a field of that width
/// holds of it, as an addend.
pub(crate) fn in_width(value: i64, width: u32) -> i64 {
    if width >= 8 {
        return value;
    }
    let shift = 64 - 8 * width;
    (value << shift) >> shift
}

/// Whether `value` fits a field of `width` bytes, as a signed or an
/// unsigned number.
pub(crate) fn fits(value: i64, width: u32) -> bool {
    if width >= 8 {
        return true;
    }
    let bits = 8 * width;
    let high = value >> (bits - 1);
    high == 0 || high == -1 || value >> bits == 0
}
