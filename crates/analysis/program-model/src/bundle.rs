//! The .NET application in the file of its native host
//! ([`turbonop_clr::bundle`]), of an image of any format.

use turbonop_image::{AnyImage, ImageView};

pub use turbonop_clr::bundle::{Bundle, BundledFile, FileKind, find};

/// The sections of data a host's marker is in: a PE or ELF image's, and a
/// Mach-O one's.
const DATA: [&[u8]; 2] = [b".data", b"__data"];

/// The application in `image`, whose file is `data`, if it is a host with
/// one that reads.
pub fn of(image: &AnyImage<'_>, data: &[u8]) -> Option<Bundle> {
    let sections = image.sections().iter();
    let places = sections
        .filter(|s| DATA.contains(&s.name))
        .map(|s| s.file_offset..s.file_offset.saturating_add(s.file_size));
    find(data, places)
}
