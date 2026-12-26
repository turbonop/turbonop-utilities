//! An image's call frame information, as its unwinder reads it: each
//! function's FDE in `.eh_frame` (an ELF image's) or `__eh_frame` (a
//! Mach-O image's), with its size, its LSDA (its language's exception
//! table: catch clauses, cleanups), and its personality routine.

use turbonop_dwarf::cfi::{Cfi, CfiKind, Entry};
use turbonop_dwarf::exception_table;
use turbonop_image::{AnyImage, Format, ImageView};

/// A function's frame description.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Frame {
    /// The function's address.
    pub function: u64,
    /// Its FDE's address.
    pub address: u64,
    /// How long the function is.
    pub length: u64,
    /// Its FDE's bytes (to the next entry).
    pub size: u64,
    /// Its LSDA's address, if it has one.
    pub lsda: Option<u64>,
    /// Its CIE's personality routine's address, if any.
    pub personality: Option<u64>,
}

/// Part of a table that describes one function, and so is there because the
/// function is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Description {
    pub address: u64,
    pub size: u64,
    /// The function's address.
    pub function: u64,
}

/// What a linked ELF or Mach-O image has that describes its functions, each
/// by itself: their FDEs, their entries in `.eh_frame_hdr`, and their LSDAs
/// (see [`ExceptionTables`]; one that several functions share, after folding,
/// is no one's). What functions share isn't there: CIEs, and
/// the entries of `__unwind_info` and `.ARM.exidx`, each of which is for all
/// the functions up to the next.
pub fn descriptions(image: &AnyImage<'_>) -> Vec<Description> {
    let mut out: Vec<Description> = Vec::new();
    let frames = if image.elf_image().is_some() || image.macho_image().is_some() {
        frames(image)
    } else {
        return out;
    };
    let mut lsdas: Vec<(u64, u64)> = frames
        .iter()
        .filter_map(|f| Some((f.lsda?, f.function)))
        .collect();
    if let Some(elf) = image.elf_image() {
        for s in elf.sections() {
            let entries = match s.name {
                b".eh_frame" => elf.eh_frame(s),
                b".eh_frame_hdr" => elf.eh_frame_hdr(s),
                _ => continue,
            };
            out.extend(entries.iter().map(|e| Description {
                address: s.addr.saturating_add(e.offset),
                size: e.size,
                function: e.pc,
            }));
        }
    } else {
        out.extend(frames.iter().map(|f| Description {
            address: f.address,
            size: f.size,
            function: f.function,
        }));
        lsdas.extend(compact_lsdas(image));
    }
    let tables = ExceptionTables::new(image, lsdas.iter().map(|l| l.0));
    lsdas.sort_unstable();
    lsdas.dedup();
    for (i, &(address, function)) in lsdas.iter().enumerate() {
        let size = tables.size(image, address);
        let next = lsdas.get(i + 1).map(|n| n.0);
        let shared = next == Some(address) || i > 0 && lsdas[i - 1].0 == address;
        if !shared && size > 0 {
            out.push(Description {
                address,
                size,
                function,
            });
        }
    }
    out
}

/// An image's sections of LSDAs, and where the LSDAs its functions use start.
#[derive(Clone, Debug)]
pub struct ExceptionTables {
    /// Each section: `[start, end)`.
    sections: Vec<(u64, u64)>,
    /// Sorted, each once.
    starts: Vec<u64>,
}

impl ExceptionTables {
    /// Those of `image`, whose functions use the LSDAs at `lsdas` (in any
    /// order).
    pub fn new(image: &AnyImage<'_>, lsdas: impl Iterator<Item = u64>) -> Self {
        let named = |n: &[u8]| n.starts_with(b".gcc_except_table") || n == b"__gcc_except_tab";
        let sections = image.sections();
        let sections = (sections.iter().filter(|s| named(s.name)))
            .map(|s| (s.address, s.address.saturating_add(s.vm_size)))
            .collect();
        let mut starts: Vec<u64> = lsdas.collect();
        starts.sort_unstable();
        starts.dedup();
        Self { sections, starts }
    }

    /// The size of the LSDA at `address`: what it says itself (and what
    /// aligns the next), as the table of a function the linker discarded can
    /// follow it, which nothing refers to; or, if it isn't as compilers' are,
    /// to the next, or its section's end. 0, if it is in none.
    pub fn size(&self, image: &AnyImage<'_>, address: u64) -> u64 {
        let section = |s: &&(u64, u64)| (s.0..s.1).contains(&address);
        let Some(&(_, end)) = self.sections.iter().find(section) else {
            return 0;
        };
        let next = self.starts.partition_point(|&s| s <= address);
        let next = self.starts.get(next).copied().unwrap_or(end).min(end);
        let most = next - address;
        let pointer = image.arch().pointer_size().unwrap_or(8);
        let said = image
            .bytes_at(address, most)
            .and_then(|data| exception_table::length(data, image.endian(), pointer))
            .map(|n| n as u64);
        said.map_or(most, |size| size.next_multiple_of(LSDA_ALIGNMENT).min(most))
    }

    /// What the LSDA at `address` refers to for the types it catches: their
    /// type information, or pointers to it (`DW.ref._ZTI1T`).
    pub fn types(&self, image: &AnyImage<'_>, address: u64) -> Vec<u64> {
        let pointer = image.arch().pointer_size().unwrap_or(8);
        image
            .bytes_at(address, self.size(image, address))
            .and_then(|data| exception_table::types(data, address, image.endian(), pointer))
            .unwrap_or_default()
    }
}

/// What compilers align LSDAs to.
const LSDA_ALIGNMENT: u64 = 4;

/// The LSDAs that a Mach-O image's `__unwind_info` lists: each one's address,
/// and its function's.
fn compact_lsdas(image: &AnyImage<'_>) -> Vec<(u64, u64)> {
    let Some(m) = image.macho_image() else {
        return Vec::new();
    };
    let functions = m
        .unwind_info()
        .map_or_else(Vec::new, |u| u.functions(m.image_base()));
    functions
        .iter()
        .filter_map(|f| Some((f.lsda?, f.address)))
        .collect()
}

/// The image's frame descriptions (none for a format without
/// `.eh_frame`).
pub fn frames(image: &AnyImage<'_>) -> Vec<Frame> {
    let mut out = Vec::new();
    if !matches!(image.format(), Format::Elf | Format::MachO) {
        return out;
    }
    for s in image
        .sections()
        .iter()
        .filter(|s| (s.name == b".eh_frame" || s.name == b"__eh_frame") && s.file_size > 0)
    {
        let Some(data) = image.bytes_at(s.address, s.file_size.min(s.vm_size)) else {
            continue;
        };
        let cfi = Cfi {
            data,
            kind: CfiKind::EhFrame,
            endian: image.endian(),
            address: s.address,
            address_size: image.arch().pointer_size().unwrap_or(8),
            text_base: None,
            data_base: None,
        };
        let entries: Vec<Entry<'_>> = cfi.entries().collect();
        let offset = |e: &Entry<'_>| match e {
            Entry::Cie(c) => c.offset,
            Entry::Fde(f) => f.offset,
        };
        // Each CIE's personality routine, by its offset (the first CIE
        // at an offset, as a search from the start finds).
        let mut personalities = turbonop_hash::Map::default();
        for e in &entries {
            if let Entry::Cie(c) = e {
                personalities.entry(c.offset).or_insert(c.personality);
            }
        }
        let personality = |cie: u64| personalities.get(&cie).copied().flatten();
        for (i, e) in entries.iter().enumerate() {
            if let Entry::Fde(f) = e {
                let end = entries.get(i + 1).map_or(data.len() as u64, offset);
                out.push(Frame {
                    function: f.pc_begin,
                    address: s.address.saturating_add(f.offset),
                    length: f.pc_range,
                    size: end.saturating_sub(f.offset),
                    lsda: f.lsda,
                    personality: personality(f.cie),
                });
            }
        }
    }
    out
}
