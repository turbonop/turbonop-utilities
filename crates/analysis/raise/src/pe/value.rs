//! What a field of an image holds: a relocation type's value for its
//! target, as the linker writes it, read both ways (the addend from the
//! bytes, given the target; the bytes, given the target and addend).

use turbonop_isa::Relation;

use crate::relocation::{Addend, Mapping};

/// Where things are in an image, for the values of its fields.
pub(crate) trait Places {
    /// The image's preferred base.
    fn base(&self) -> u64;
    /// The output section (from 1) holding `rva`, and its start.
    fn section_of(&self, rva: u32) -> Option<(u16, u32)>;
    /// The file offset of `rva`.
    fn file_offset(&self, rva: u32) -> Option<u32>;
}

/// What a field of `mapping`'s type at `site` holds for its target at
/// `target` with an addend of 0 (the addend adds to it): `None` for a type
/// an image can't hold.
pub(crate) fn relocation_value(
    mapping: &Mapping,
    target: u32,
    site: u32,
    places: &impl Places,
) -> Option<i64> {
    let target = i64::from(target);
    Some(match (mapping.relation, mapping.after, mapping.addend) {
        // (PC-relative: from the end of the field, and `after` bytes more.)
        (Relation::Address, Some(after), Addend::Little(width)) => {
            target - (i64::from(site) + i64::from(width) + i64::from(after))
        }
        (Relation::Address, None, Addend::Little(_)) => {
            i64::try_from(places.base()).ok()?.wrapping_add(target)
        }
        (Relation::ImageRelative, None, Addend::Little(_)) => target,
        (Relation::SectionRelative, None, Addend::Little(_)) => {
            let (_, start) = places.section_of(u32::try_from(target).ok()?)?;
            target - i64::from(start)
        }
        (Relation::SectionIndex, None, Addend::Little(_)) => {
            i64::from(places.section_of(u32::try_from(target).ok()?)?.0)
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
