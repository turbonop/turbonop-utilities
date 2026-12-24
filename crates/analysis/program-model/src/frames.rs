//! An image's call frame information, as its unwinder reads it: each
//! function's FDE in `.eh_frame` (an ELF image's) or `__eh_frame` (a
//! Mach-O image's), with its size, its LSDA (its language's exception
//! table: catch clauses, cleanups), and its personality routine.

use turbonop_dwarf::cfi::{Cfi, CfiKind, Entry};
use turbonop_image::{AnyImage, ImageView};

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
/// (each to the next, or its section's end; one that several functions share,
/// after folding, is no one's). What functions share isn't there: CIEs, and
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
    // The LSDAs, by address.
    let tables: Vec<(u64, u64)> = image
        .sections()
        .iter()
        .filter(|s| s.name.starts_with(b".gcc_except_table") || s.name == b"__gcc_except_tab")
        .map(|s| (s.address, s.address.saturating_add(s.vm_size)))
        .collect();
    lsdas.sort_unstable();
    lsdas.dedup();
    for (i, &(address, function)) in lsdas.iter().enumerate() {
        let table = tables.iter().find(|t| (t.0..t.1).contains(&address));
        let Some(&(_, end)) = table else { continue };
        let next = lsdas.get(i + 1).map(|n| n.0);
        let shared = next == Some(address) || i > 0 && lsdas[i - 1].0 == address;
        if !shared {
            let end = next.map_or(end, |n| n.min(end));
            out.push(Description {
                address,
                size: end - address,
                function,
            });
        }
    }
    out
}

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
    if image.elf().is_none() && image.macho().is_none() {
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
