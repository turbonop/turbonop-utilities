//! The bytes of an image's data, by their addresses.

use turbonop_image::ImageView as _;

/// The file's bytes at an address: as many as its section has there.
pub fn file_bytes<'d>(image: &turbonop_image::AnyImage<'d>, start: u64, len: u64) -> &'d [u8] {
    file_bytes_in(image, image.sections(), start, len)
}

/// [`file_bytes`], of `sections` (the image's, listed once: a
/// WebAssembly module's take reading its names).
pub fn file_bytes_in<'d>(
    image: &turbonop_image::AnyImage<'d>,
    sections: &[turbonop_image::Section<'d>],
    start: u64,
    len: u64,
) -> &'d [u8] {
    let Some(s) = sections
        .iter()
        .find(|s| s.file_size > 0 && start >= s.address && start - s.address < s.file_size)
    else {
        return &[];
    };
    let len = len.min(s.file_size - (start - s.address));
    image.bytes_at(start, len).unwrap_or(&[])
}

/// Whether an ELF section holds what the loader or the unwinder reads, by
/// its name: addresses in it are symbols', or offsets, not pointers.
fn is_metadata(name: &str) -> bool {
    matches!(
        name,
        ".dynsym"
            | ".dynstr"
            | ".dynamic"
            | ".hash"
            | ".gnu.hash"
            | ".gnu.version"
            | ".gnu.version_r"
            | ".gnu.version_d"
            | ".eh_frame"
            | ".eh_frame_hdr"
            | ".ARM.exidx"
            | ".ARM.extab"
            | ".MIPS.abiflags"
            | ".reginfo"
            | ".interp"
    ) || [".rel.", ".rela.", ".relr.", ".note."]
        .iter()
        .any(|start| name.starts_with(start))
}

/// The addresses in the data of an image whose linker resolved them in
/// place (a static ELF executable; a PE image linked `/FIXED`: no
/// relocations to say where they are; a WebAssembly module): its aligned
/// words that are addresses in its sections (as `target` gives a word's
/// address in the image: less a PE image's preferred base, or in a module's
/// linear memory). Each one's slot, and what it holds.
pub fn data_words(
    image: &turbonop_image::AnyImage<'_>,
    sections: &[crate::Section],
    width: u64,
    target: impl Fn(u64) -> Option<u64>,
) -> Vec<(u64, u64)> {
    if width == 0 {
        return Vec::new();
    }
    let loaded: Vec<(u64, u64)> = sections
        .iter()
        .map(|s| {
            let size = s.size.vm.max(s.size.file);
            (s.addr, s.addr.saturating_add(size))
        })
        .collect();
    let big = image.endian() == turbonop_core::Endian::Big;
    let mut out = Vec::new();
    for s in sections
        .iter()
        .filter(|s| !s.code() && s.size.file > 0)
        // (A GOT's entry is its code's reference: see `turbonop-references`.)
        .filter(|s| s.name != ".got" && s.name != ".got2")
        // (What the loader and the unwinder read, no data of the program's.)
        .filter(|s| !is_metadata(&s.name))
    {
        // (The bytes the file has: a section's size is what its header
        // says, which a damaged file can make anything.)
        // (A PE section's file size is padded past its contents.)
        let size = if s.size.vm > 0 {
            s.size.file.min(s.size.vm)
        } else {
            s.size.file
        };
        let first = s.addr.checked_next_multiple_of(width).unwrap_or(u64::MAX);
        let data = file_bytes(image, first, size.saturating_sub(first - s.addr));
        for (i, w) in data.chunks_exact(width as usize).enumerate() {
            let v = if big {
                w.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            } else {
                w.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            };
            if let Some(to) = target(v)
                && loaded.iter().any(|&(start, end)| to >= start && to < end)
            {
                out.push((first + i as u64 * width, to));
            }
        }
    }
    out
}
