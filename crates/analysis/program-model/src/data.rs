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

/// The addresses of some sections, to ask which are among them: of a
/// WebAssembly module, whose data segments are sections, there can be
/// thousands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Loaded(Vec<(u64, u64)>);

impl Loaded {
    /// Those of `sections`.
    pub fn of<'s>(sections: impl Iterator<Item = &'s crate::Section>) -> Self {
        let mut spans: Vec<(u64, u64)> = sections
            .map(|s| {
                let size = s.size.vm.max(s.size.file);
                (s.addr, s.addr.saturating_add(size))
            })
            .collect();
        spans.sort_unstable();
        // (Those that meet, as one: then the last that starts at or before
        // an address is the only one that can hold it.)
        spans.dedup_by(|next, last| {
            let meet = next.0 <= last.1;
            if meet {
                last.1 = last.1.max(next.1);
            }
            meet
        });
        Self(spans)
    }

    /// Whether one of them holds `address`.
    pub fn holds(&self, address: u64) -> bool {
        let after = self.0.partition_point(|s| s.0 <= address);
        after > 0 && address < self.0[after - 1].1
    }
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
    let loaded = Loaded::of(sections.iter());
    let listed = image.sections();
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
        let data = file_bytes_in(image, listed, first, size.saturating_sub(first - s.addr));
        for (i, w) in data.chunks_exact(width as usize).enumerate() {
            let v = if big {
                w.iter().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            } else {
                w.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x))
            };
            if let Some(to) = target(v)
                && loaded.holds(to)
            {
                out.push((first + i as u64 * width, to));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_among_sections() {
        // Out of order, one inside another, two that meet, one of no size,
        // and one that ends past the last address.
        let spans = [
            (0x300, 0x10),
            (0x100, 0x80),
            (0x110, 0x10),
            (0x180, 0x20),
            (0x200, 0),
            (u64::MAX - 4, 0x10),
        ];
        let sections = spans.map(|(addr, size)| crate::Section {
            name: String::new(),
            addr,
            size: crate::Size { file: 0, vm: size },
            vm_padding: 0,
            characteristics: 0,
            flags: turbonop_image::SectionFlags::default(),
        });
        let loaded = Loaded::of(sections.iter());
        let near = spans.iter().flat_map(|&(at, size)| {
            let end = at.saturating_add(size);
            [at - 1, at, end - 1, end, end.saturating_add(1)]
        });
        for a in near.chain([0, 0x150, 0x1f0]) {
            let holds = |&(at, size): &(u64, u64)| a >= at && a < at.saturating_add(size);
            assert_eq!(loaded.holds(a), spans.iter().any(holds), "{a:#x}");
        }
        assert!(!Loaded::default().holds(0));
    }
}
