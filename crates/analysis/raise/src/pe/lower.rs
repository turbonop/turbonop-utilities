//! A module raised from an image, lowered back to an image.

use alloc::borrow::Cow;
use alloc::vec;
use alloc::vec::Vec;

use turbonop_coff::Machine;
use turbonop_coff::relocation::arm64;
use turbonop_coff::section_characteristics as scn;
use turbonop_isa::{Label, Referent, Relation, SectionId};
use turbonop_isa_code::any::{AnyEncode, VisitCode};
use turbonop_isa_code::{AnyCode, DataField};
use turbonop_pe_image::relocation::{base_relocation_table, base_relocation_type};
use turbonop_pe_image::{directory, model};

use super::raise::align_up;
use super::thunks;
use super::value::{Places, field_value, fits, in_width};
use super::{DirectoryFormat, ImageFormat, OutputContents, PieceFormat, SymbolKind};
use crate::code::{self, KindChoice};
use crate::error::LowerError;
use crate::module::{Contents, Definition, FormatData, Module, SectionFormat, SymbolFormat};
use crate::relocation::{self, RelocationMap};

/// An image, lowered.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Lowered {
    /// The image file's bytes.
    pub image: Vec<u8>,
    /// Whether the image was signed and lowered changed, so its
    /// certificate was dropped.
    pub certificate_dropped: bool,
    /// Each piece's RVA in it, by the module's section order.
    pub rvas: Vec<u32>,
    /// Each piece's size in it, by the module's section order.
    pub sizes: Vec<u32>,
    /// ARM64's room for range-extension thunks after each piece, by the
    /// module's section order: 0 for none.
    pub rooms: Vec<u32>,
    /// Where every label is, sorted by label.
    pub labels: Vec<LabelPlace>,
    /// Every reference a linker applies a relocation for, sorted by site:
    /// what a FIXUP record says of it.
    pub relocations: Vec<Relocation>,
    /// The sorted tables whose entries the sort moved: each entry's new
    /// place.
    pub sorted: Vec<SortedPiece>,
}

/// Where a label is in a lowered image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LabelPlace {
    /// The label.
    pub label: Label,
    /// Its piece, by the module's section order.
    pub piece: u32,
    /// Its offset there.
    pub offset: u32,
}

/// A relocation a linker would have applied to a lowered image.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Relocation {
    /// The RVA of its field.
    pub site: u32,
    /// Its COFF relocation type.
    pub kind: u16,
    /// The RVA of the symbol it names, without the addend.
    pub target: u32,
    /// What a FIXUP record says of the symbol ([`turbonop_pdb::fixup::flags`]):
    /// a function, or a label.
    pub flags: u16,
    /// Whether it is in code (an instruction's, or data in a code
    /// piece's), rather than data's (where the format's own tables' fields,
    /// which a FIXUP stream doesn't list, are references too).
    pub in_code: bool,
    /// Whether it is an ARM64 range-extension thunk's (its `ADRP` or
    /// `ADD`, to the target), or a branch's to a thunk: lowering places
    /// thunks, so it needn't be where an old record's moved.
    pub thunk: bool,
}

/// A sorted table whose entries lowering moved: its piece, its entries'
/// size, and each entry's new index (by its index in the module's bytes).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct SortedPiece {
    /// The piece, by the module's section order.
    pub piece: u32,
    /// Each entry's size.
    pub stride: u32,
    /// Each entry's new index.
    pub order: Vec<u32>,
}

/// A piece, lowered on its own.
struct Out {
    /// Its bytes (none if it is zero-fill), relocations' fields holding
    /// their addends.
    bytes: Vec<u8>,
    size: u32,
    uninitialized: bool,
    /// Its labels' offsets.
    labels: Vec<(Label, u64)>,
    /// Its code's relocations.
    relocations: Vec<code::Lowered>,
}

/// An output section, laid out.
#[derive(Clone, Copy, Debug, Default)]
struct Placed {
    rva: u32,
    extent: u32,
    /// How many bytes from its start the file holds.
    held: u32,
    file_offset: u32,
}

/// Where things are in the new layout.
struct NewPlaces<'a> {
    base: u64,
    sections: &'a [Placed],
    tls: Option<(u32, u32)>,
}

impl Places for NewPlaces<'_> {
    fn base(&self) -> u64 {
        self.base
    }

    fn section_of(&self, rva: u32) -> Option<(u16, u32)> {
        let k = self
            .sections
            .iter()
            .position(|s| s.rva <= rva && rva < s.rva + s.extent.max(1))?;
        Some((u16::try_from(k + 1).ok()?, self.sections[k].rva))
    }

    fn file_offset(&self, rva: u32) -> Option<u32> {
        let s = self
            .sections
            .iter()
            .find(|s| s.rva <= rva && rva <= s.rva + s.held && s.held != 0)?;
        Some(s.file_offset + (rva - s.rva))
    }

    fn tls(&self) -> Option<(u32, u32)> {
        self.tls
    }
}

/// `module`, raised from an image ([`raise`](super::raise)), as an image:
/// its pieces laid out in order, its code assembled, its references
/// patched, and its derived tables made again. A module raised and not
/// changed lowers to the image it was raised from, byte for byte.
///
/// # Errors
///
/// [`LowerError`]: the module isn't an image's; code doesn't assemble; a
/// reference's referent has no address, or its value doesn't fit its
/// field; or the pieces don't lay out as an image can be.
pub fn lower(module: &Module<'_>) -> Result<Lowered, LowerError> {
    lower_pieces(module, module.sections.len())
}

/// [`lower`], of the module's first `count` sections only: its pieces,
/// when sections that aren't the image's follow them (an
/// [`ImageFunctions`](super::ImageFunctions)' `.debug$S`).
///
/// # Errors
///
/// As [`lower`].
#[allow(clippy::too_many_lines)]
pub fn lower_pieces(module: &Module<'_>, count: usize) -> Result<Lowered, LowerError> {
    let Prepared {
        format,
        map,
        pieces,
        outs,
        by_output,
        rooms,
        places,
        size_of_headers,
        file_alignment,
        section_alignment,
    } = prepare(module, count)?;
    let indexes: Vec<usize> = (0..pieces.len()).collect();
    let image = &format.image;
    let headers = &image.headers;
    let (placed, piece_rvas, mut relocations_bytes) = lay_out(
        module,
        format,
        &by_output,
        &outs,
        &rooms,
        &places,
        map,
        size_of_headers,
        file_alignment,
        section_alignment,
    )?;

    // Where every label and symbol is.
    let mut labels: Vec<(Label, u32)> = Vec::new();
    for (k, out) in outs.iter().enumerate() {
        for &(l, o) in &out.labels {
            labels.push((
                l,
                piece_rvas[k] + u32::try_from(o).map_err(|_| LowerError::Layout)?,
            ));
        }
    }
    labels.sort_unstable_by_key(|l| l.0);
    let label_rva = |l: Label| -> Option<u32> {
        labels
            .binary_search_by_key(&l, |x| x.0)
            .ok()
            .map(|k| labels[k].1)
    };
    let symbol_rvas: Vec<Option<u32>> = module
        .symbols
        .iter()
        .map(|s| match (&s.definition, &s.format) {
            (Definition::Label { label, .. }, _) => label_rva(*label),
            (_, SymbolFormat::Pe(f)) if f.kind == SymbolKind::ImageBase => Some(0),
            (Definition::Absolute(v), _) => u32::try_from(*v).ok(),
            (_, SymbolFormat::Pe(f)) => Some(f.rva),
            _ => None,
        })
        .collect();
    let resolve = |referent: Referent| -> Option<u32> {
        match referent {
            Referent::Symbol(id) => symbol_rvas.get(id.0 as usize).copied().flatten(),
            Referent::Label(l) => label_rva(l),
            Referent::Image => Some(0),
            _ => None,
        }
    };
    let at = |r: &turbonop_isa::Reference| {
        resolve(r.referent).and_then(|rva| u32::try_from(i64::from(rva) + r.addend).ok())
    };
    let tls = match &format.tls {
        Some((start, end)) => Some((
            at(start).ok_or(LowerError::Layout)?,
            at(end).ok_or(LowerError::Layout)?,
        )),
        None => None,
    };
    let places = NewPlaces {
        base: headers.image_base,
        sections: &placed,
        tls,
    };

    // ARM64's thunks: in each piece's room, one to each place its
    // branches can't reach, in the order they first name them; each such
    // branch goes to its thunk.
    let flags_of = |id: turbonop_isa::SymbolId| -> u16 { fixup_flags(module, id) };
    let mut redirects: Vec<Vec<(u32, u32)>> = vec![Vec::new(); outs.len()];
    let mut thunk_list: Vec<(usize, u32, u32, u16)> = Vec::new(); // (output, at, to, flags)
    for (k, &room) in rooms.iter().enumerate() {
        if room == 0 {
            continue;
        }
        let (start, end) = (piece_rvas[k], piece_rvas[k] + outs[k].size);
        let mut slots: Vec<(u32, turbonop_isa::SymbolId)> = Vec::new();
        for (offset, kind, symbol) in branches_of(module, k, &outs[k], map) {
            let Some(to) = symbol_rvas.get(symbol.0 as usize).copied().flatten() else {
                continue;
            };
            if (start..end).contains(&to) || thunks::reaches(kind, start + offset, to) {
                continue;
            }
            let i = match slots.iter().position(|s| s.0 == to) {
                Some(i) => i,
                None => {
                    slots.push((to, symbol));
                    slots.len() - 1
                }
            };
            let at = end + thunks::THUNK * u32::try_from(i).map_err(|_| LowerError::Layout)?;
            redirects[k].push((offset, at));
        }
        if thunks::THUNK * u32::try_from(slots.len()).map_err(|_| LowerError::Layout)? > room {
            return Err(LowerError::Layout);
        }
        for (i, (to, symbol)) in slots.into_iter().enumerate() {
            let at = end + thunks::THUNK * u32::try_from(i).map_err(|_| LowerError::Layout)?;
            thunk_list.push((usize::from(pieces[k].output), at, to, flags_of(symbol)));
        }
        redirects[k].sort_unstable();
    }

    // Each piece patched (and sorted), in parallel.
    let patched = turbonop_par::map_balanced(&indexes, 16, |&k| {
        patch(
            module,
            k,
            &outs[k],
            piece_rvas[k],
            pieces[k],
            map,
            &places,
            &resolve,
            &flags_of,
            &redirects[k],
        )
    });
    let patched: Vec<Patched> = patched.into_iter().collect::<Result<_, _>>()?;
    let mut relocations: Vec<Relocation> = Vec::new();
    for &(_, at, to, flags) in &thunk_list {
        for (site, kind) in [(at, arm64::PAGEBASE_REL21), (at + 4, arm64::PAGEOFFSET_12A)] {
            relocations.push(Relocation {
                site,
                kind,
                target: to,
                flags,
                in_code: true,
                thunk: true,
            });
        }
    }
    let mut sorted = Vec::new();
    let mut label_places: Vec<LabelPlace> = Vec::with_capacity(labels.len());
    for (k, (p, out)) in patched.iter().zip(&outs).enumerate() {
        relocations.extend_from_slice(&p.relocations);
        let piece = u32::try_from(k).map_err(|_| LowerError::Layout)?;
        if let Some((stride, order)) = &p.order {
            sorted.push(SortedPiece {
                piece,
                stride: *stride,
                order: order.clone(),
            });
        }
        for &(label, offset) in &out.labels {
            label_places.push(LabelPlace {
                label,
                piece,
                offset: u32::try_from(offset).map_err(|_| LowerError::Layout)?,
            });
        }
    }
    relocations.sort_unstable_by_key(|r| (r.site, r.kind));
    label_places.sort_unstable_by_key(|l| l.label);

    // The sections' bytes.
    let mut new = image.clone();
    for (i, (output, place)) in format.outputs.iter().zip(&placed).enumerate() {
        let data = match output.contents {
            OutputContents::Pieces => {
                let mut data = vec![output.fill; place.held as usize];
                for &k in &by_output[i] {
                    let at = (piece_rvas[k] - place.rva) as usize;
                    let bytes = &patched[k].bytes;
                    if let Some(slot) = data.get_mut(at..at + bytes.len()) {
                        slot.copy_from_slice(bytes);
                    }
                }
                for &(_, at, to, _) in thunk_list.iter().filter(|t| t.0 == i) {
                    let words = thunks::thunk_words(at, to);
                    let at = (at - place.rva) as usize;
                    let slot = data
                        .get_mut(at..at + thunks::THUNK as usize)
                        .ok_or(LowerError::Layout)?;
                    for (w, word) in slot.chunks_mut(4).zip(words) {
                        w.copy_from_slice(&word.to_le_bytes());
                    }
                }
                data
            }
            OutputContents::BaseRelocations => core::mem::take(&mut relocations_bytes),
        };
        let mut data = data;
        // (What the file held past the section's size in memory, up to its
        // size in the file, some linkers' padding: kept where the section
        // is as long as it was.)
        if let Some(o) = image.sections.get(i)
            && let Some(tail) = o.data.get(o.extent() as usize..)
            && data.len() == o.extent() as usize
            && tail.iter().any(|&b| b != 0)
        {
            data.extend_from_slice(tail);
        }
        let mut extent = place.extent;
        // (A base relocation section some tools left longer than its
        // blocks, zeros after them: as long again, where that moves no
        // other section.)
        if output.contents == OutputContents::BaseRelocations
            && let Some(o) = image.sections.get(i)
            && o.extent() > extent
            && (align_up(o.extent(), section_alignment) == align_up(extent, section_alignment)
                || i + 1 == format.outputs.len())
            && o.data
                .get(data.len()..o.extent() as usize)
                .is_some_and(|t| t.iter().all(|&b| b == 0))
        {
            extent = o.extent();
            data.resize(extent as usize, 0);
        }
        let s = new.sections.get_mut(i).ok_or(LowerError::Layout)?;
        s.virtual_size = extent;
        s.data = Cow::Owned(data);
    }
    let original_sections: Vec<&[u8]> = image.sections.iter().map(|s| &s.data[..]).collect();
    let overlay_before = new.filler.last().map(|f| f.offset);
    new.lay_out().map_err(LowerError::Write)?;
    for (s, p) in new.sections.iter().zip(&placed) {
        if s.virtual_address != p.rva
            || (s.size_of_raw_data != 0 && s.pointer_to_raw_data != p.file_offset)
        {
            return Err(LowerError::Layout);
        }
    }

    // The headers.
    let h = &mut new.headers;
    if let Some(entry) = &format.entry {
        h.address_of_entry_point = resolve(entry.referent)
            .and_then(|rva| u32::try_from(i64::from(rva) + entry.addend).ok())
            .ok_or(LowerError::Layout)?;
    }
    // (Each section's size in memory, file-aligned, as link.exe counts:
    // `.bss` merged into `.data` counts as initialized. Some linkers count
    // each section's size in the file instead: where the original's
    // counts are those, so are the new image's.)
    let counts = |sections: &[model::Section<'_>], in_file: bool| {
        let (mut code, mut initialized, mut uninitialized) = (0u32, 0u32, 0u32);
        for s in sections {
            let size = if in_file {
                s.size_of_raw_data
            } else {
                align_up(s.extent(), file_alignment)
            };
            if s.characteristics & scn::CNT_CODE != 0 {
                code = code.wrapping_add(size);
            }
            if s.characteristics & scn::CNT_INITIALIZED_DATA != 0 {
                initialized = initialized.wrapping_add(size);
            }
            if s.characteristics & scn::CNT_UNINITIALIZED_DATA != 0 {
                uninitialized = uninitialized.wrapping_add(size);
            }
        }
        (code, initialized, uninitialized)
    };
    let given = (
        image.headers.size_of_code,
        image.headers.size_of_initialized_data,
        image.headers.size_of_uninitialized_data,
    );
    let in_file = counts(&image.sections, true) == given && counts(&image.sections, false) != given;
    // (Where neither rule gives the original's counts, other linkers'
    // own: kept where every section is as big as it was.)
    let same_sizes = new.sections.len() == image.sections.len()
        && new.sections.iter().zip(&image.sections).all(|(n, o)| {
            n.extent() == o.extent()
                && n.size_of_raw_data == o.size_of_raw_data
                && n.characteristics == o.characteristics
        });
    let (code, initialized, uninitialized) =
        if same_sizes && counts(&image.sections, in_file) != given {
            given
        } else {
            counts(&new.sections, in_file)
        };
    let h = &mut new.headers;
    // (The first code section's address, where the original's was that;
    // some linkers' own value is kept.)
    let first_code = |sections: &[model::Section<'_>]| {
        sections
            .iter()
            .find(|s| s.characteristics & scn::CNT_CODE != 0)
            .map(|s| s.virtual_address)
    };
    if let Some(b) = first_code(&new.sections)
        && first_code(&image.sections).is_none_or(|o| o == image.headers.base_of_code)
    {
        h.base_of_code = b;
    }
    // (PE32's first section that isn't code, as link.exe has it, where
    // the original's was that.)
    let first_data = |sections: &[model::Section<'_>]| {
        sections
            .iter()
            .find(|s| s.characteristics & scn::CNT_CODE == 0)
            .map(|s| s.virtual_address)
    };
    if let Some(b) = first_data(&new.sections)
        && first_data(&image.sections) == Some(image.headers.base_of_data)
    {
        h.base_of_data = b;
    }
    h.size_of_code = code;
    h.size_of_initialized_data = initialized;
    h.size_of_uninitialized_data = uninitialized;
    let changed = new
        .sections
        .iter()
        .zip(&original_sections)
        .any(|(s, o)| s.data[..] != **o);
    let mut certificate_dropped = false;
    for (index, d) in format.directories.iter().enumerate() {
        let value = match d {
            DirectoryFormat::Kept(d) => *d,
            DirectoryFormat::Range { start, end } => {
                let at = |r: &turbonop_isa::Reference| {
                    resolve(r.referent)
                        .and_then(|rva| u32::try_from(i64::from(rva) + r.addend).ok())
                };
                let (Some(s), Some(e)) = (at(start), at(end)) else {
                    return Err(LowerError::Layout);
                };
                model::Directory {
                    address: s,
                    size: e.checked_sub(s).ok_or(LowerError::Layout)?,
                }
            }
            DirectoryFormat::BaseRelocations => {
                let k = format
                    .outputs
                    .iter()
                    .position(|o| o.contents == OutputContents::BaseRelocations)
                    .ok_or(LowerError::Layout)?;
                model::Directory {
                    address: placed[k].rva,
                    size: placed[k].extent,
                }
            }
            DirectoryFormat::Certificate(d) => {
                if changed {
                    certificate_dropped = true;
                    // (The certificate is the overlay's: dropped with it
                    // from where it starts.)
                    let shift = match (overlay_before, new.filler.last()) {
                        (Some(before), Some(after)) => after.offset.wrapping_sub(before),
                        _ => 0,
                    };
                    let at = (d.address as usize).wrapping_add(shift);
                    new.filler.retain(|f| f.offset < at);
                    model::Directory::default()
                } else {
                    *d
                }
            }
        };
        if let Some(slot) = new.directories.get_mut(index) {
            *slot = value;
        }
    }
    let _ = directory::SECURITY;

    let mut bytes = new.write().map_err(LowerError::Write)?;
    if new.headers.check_sum != 0 {
        let at = new.checksum_offset();
        let sum = model::checksum(&bytes, at);
        bytes[at..at + 4].copy_from_slice(&sum.to_le_bytes());
    }
    Ok(Lowered {
        image: bytes,
        certificate_dropped,
        rvas: piece_rvas,
        sizes: outs.iter().map(|o| o.size).collect(),
        rooms,
        labels: label_places,
        relocations,
        sorted,
    })
}

/// What laying a module's pieces out starts from.
struct Prepared<'a, 'data> {
    format: &'a super::ImageFormat<'data>,
    map: &'static RelocationMap,
    pieces: Vec<&'a PieceFormat<'data>>,
    /// Each piece, lowered on its own.
    outs: Vec<Out>,
    /// Each output section's pieces, in the module's order.
    by_output: Vec<Vec<usize>>,
    /// ARM64's room for range-extension thunks after each piece.
    rooms: Vec<u32>,
    /// Each piece's fields a base relocation patches, if no page may
    /// cross them ([`pages_uncrossed`](super::ImageFormat::pages_uncrossed)).
    places: Vec<Vec<(u32, u32)>>,
    size_of_headers: u32,
    file_alignment: u32,
    section_alignment: u32,
}

/// The module's first `count` sections, each lowered on its own (in
/// parallel), with what laying them out needs.
fn prepare<'a, 'data>(
    module: &'a Module<'data>,
    count: usize,
) -> Result<Prepared<'a, 'data>, LowerError> {
    let FormatData::Pe(format) = &module.format else {
        return Err(LowerError::Format);
    };
    let map = relocation::coff(module.machine()).ok_or(LowerError::NoMap)?;
    let count = count.min(module.sections.len());
    let pieces: Vec<&PieceFormat<'_>> = module.sections[..count]
        .iter()
        .map(|s| match &s.format {
            SectionFormat::Pe(p) => Ok(p),
            _ => Err(LowerError::Format),
        })
        .collect::<Result<_, _>>()?;

    // Each piece, lowered on its own, in parallel.
    let indexes: Vec<usize> = (0..count).collect();
    let outs =
        turbonop_par::map_balanced(&indexes, 16, |&k| lower_piece(module, k, pieces[k], map));
    let outs: Vec<Out> = outs.into_iter().collect::<Result<_, _>>()?;
    let places: Vec<Vec<(u32, u32)>> = if format.pages_uncrossed {
        (0..outs.len())
            .map(|k| piece_places(module, &outs, map, k))
            .collect()
    } else {
        Vec::new()
    };

    // The layout: each output section after the last, as the format
    // model's `lay_out` places them; each piece at its alignment.
    let image = &format.image;
    let headers = &image.headers;
    let file_alignment = headers.file_alignment;
    let section_alignment = headers.section_alignment;
    let size_of_headers = align_up(
        u32::try_from(image.headers_end()).map_err(|_| LowerError::Layout)?,
        file_alignment,
    )
    .max(headers.size_of_headers);
    // (Headers past the first section's address: no image a loader maps,
    // and laying it out would write them whole.)
    if image
        .sections
        .first()
        .is_some_and(|s| size_of_headers > s.virtual_address)
    {
        return Err(LowerError::Layout);
    }
    let mut by_output: Vec<Vec<usize>> = vec![Vec::new(); format.outputs.len()];
    for (k, p) in pieces.iter().enumerate() {
        by_output
            .get_mut(usize::from(p.output))
            .ok_or(LowerError::Layout)?
            .push(k);
    }
    // ARM64's room for range-extension thunks after each piece of code
    // that branches out of itself: as the image had them, or, if it had
    // no code that branches out, by link.exe's rule (once the code is
    // 32 KB, under `/DEBUG`, which an image with a PDB was linked with).
    let rooms = if module.machine() == Machine::ARM64 {
        thunk_rooms(module, format, &pieces, &outs)
    } else {
        vec![0; outs.len()]
    };
    let none = vec![0; outs.len()];
    let with_rooms = rooms.iter().any(|&r| r != 0)
        && match format.thunk_rooms {
            Some(found) => found,
            None => {
                let (placed, _, _) = lay_out(
                    module,
                    format,
                    &by_output,
                    &outs,
                    &none,
                    &places,
                    map,
                    size_of_headers,
                    file_alignment,
                    section_alignment,
                )?;
                let code: u32 = placed
                    .iter()
                    .zip(&image.sections)
                    .filter(|(_, s)| s.characteristics & scn::CNT_CODE != 0)
                    .map(|(p, _)| p.extent)
                    .sum();
                code >= thunks::ROOMS_FROM
            }
        };
    let rooms = if with_rooms { rooms } else { none };
    Ok(Prepared {
        format,
        map,
        pieces,
        outs,
        by_output,
        rooms,
        places,
        size_of_headers,
        file_alignment,
        section_alignment,
    })
}

/// What [`fit`] found.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fit {
    /// The pieces that must take their original sizes for every pinned
    /// piece to keep its place, by the module's section order; empty if
    /// the module lays out as it is.
    pub restore: Vec<usize>,
}

/// Whether the pinned pieces of `module`'s first `count` sections keep
/// their places as the pieces are now, and if not, which pieces that grew
/// must take their sizes in `original` (each piece's size and room, by the
/// module's section order, as the module was raised: [`Lowered::sizes`]
/// and [`Lowered::rooms`]) for them to.
///
/// Lowering places a piece that would overlap a pinned one after it
/// ([`place_pieces`]), so what grows only pushes the pinned pieces of the
/// sections after: where a section of pieces would end past the next
/// section's start (and a later section holds a pinned piece), the fewest
/// of its pieces that grew take their old sizes, those that grew most
/// first; and if that isn't enough, those that shrank too (what follows
/// a piece that shrank moves earlier, and may then not fit before a
/// pinned piece, or need room to keep a field from crossing a page, and
/// go past it).
///
/// # Errors
///
/// [`LowerError`]: as [`lower_pieces`].
pub fn fit(module: &Module<'_>, count: usize, original: &[u32]) -> Result<Fit, LowerError> {
    let p = prepare(module, count)?;
    let image = &p.format.image;
    let span = |k: usize| p.outs[k].size.checked_add(p.rooms[k]);
    let pinned = |k: usize| p.pieces[k].pinned;
    // Whether an output section after each holds a pinned piece: if so,
    // its end can't pass the next section's start.
    let n = p.format.outputs.len();
    let mut later = vec![false; n];
    for i in (0..n.saturating_sub(1)).rev() {
        later[i] = later[i + 1] || p.by_output[i + 1].iter().any(|&k| pinned(k));
    }
    let mut restored = vec![false; p.pieces.len()];
    let mut address = align_up(p.size_of_headers, p.section_alignment);
    for (i, output) in p.format.outputs.iter().enumerate() {
        let end = match output.contents {
            OutputContents::BaseRelocations => {
                let extent = image.sections.get(i).map_or(0, model::Section::extent);
                address.checked_add(extent).ok_or(LowerError::Layout)?
            }
            OutputContents::Pieces => {
                // (A section with a pinned piece starts where it did: after
                // one that shrank, past a gap.)
                if p.by_output[i].iter().any(|&k| pinned(k))
                    && let Some(va) = image.sections.get(i).map(|s| s.virtual_address)
                    && va > address
                {
                    address = va;
                }
                let limit = if later[i] {
                    image
                        .sections
                        .get(i + 1)
                        .map_or(u32::MAX, |s| s.virtual_address)
                } else {
                    u32::MAX
                };
                let pieces = &p.by_output[i];
                // The pieces that grew, the most first, then those that
                // shrank, the most first; each one's place in that order
                // (`usize::MAX` if its size is the same).
                let mut grew: Vec<(bool, u32, usize)> = pieces
                    .iter()
                    .filter(|&&k| !pinned(k))
                    .filter_map(|&k| {
                        let (now, was) = (span(k)?, *original.get(k)?);
                        (now != was).then_some((now < was, now.abs_diff(was), k))
                    })
                    .collect();
                grew.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)).then(a.2.cmp(&b.2)));
                let grown = grew.iter().filter(|g| !g.0).count();
                let mut rank = vec![usize::MAX; p.pieces.len()];
                for (r, &(_, _, k)) in grew.iter().enumerate() {
                    rank[k] = r;
                }
                // Where the section ends with the first `m` that grew at
                // their old sizes.
                let end = |m: usize| {
                    place_pieces(module, pieces, address, &p.places, |k| {
                        if rank[k] < m {
                            original.get(k).copied()
                        } else {
                            span(k)
                        }
                    })
                    .map(|(_, end)| end)
                };
                let fits = |m: usize| end(m).is_ok_and(|e| e <= limit);
                // (Where even all of them don't fit, all take their old
                // sizes all the same: the fields a base relocation patches
                // are where they were in a piece that takes its old order
                // back, which this layout can't know, and the pieces may
                // fit so. Where they don't, nothing more can be restored,
                // and lowering says so.)
                let m = if fits(0) {
                    0
                } else if !fits(grew.len()) {
                    grew.len()
                } else {
                    // (The fewest: the end mostly falls as more take their
                    // old sizes; where it doesn't, the search lands on a
                    // count that fits all the same. Those that grew first.)
                    let (mut lo, mut hi) = if fits(grown) {
                        (0, grown)
                    } else {
                        (grown, grew.len())
                    };
                    while lo < hi {
                        let mid = lo + (hi - lo) / 2;
                        if fits(mid) {
                            hi = mid;
                        } else {
                            lo = mid + 1;
                        }
                    }
                    lo
                };
                for &(_, _, k) in &grew[..m] {
                    restored[k] = true;
                }
                // (Where it doesn't fit, the section after starts where it
                // did, for the sections after it to be fitted as they are.)
                match end(m) {
                    Ok(e) if e <= limit => e,
                    _ => limit.min(
                        image
                            .sections
                            .get(i + 1)
                            .map_or(u32::MAX, |s| s.virtual_address),
                    ),
                }
            }
        };
        address = align_up(end, p.section_alignment);
    }
    let restore = (0..restored.len()).filter(|&k| restored[k]).collect();
    Ok(Fit { restore })
}

/// The name of the code section [`overflow`] adds.
pub const OVERFLOW: [u8; 8] = *b".moved\0\0";

/// Moves those of `pieces` (by the module's section order) that may go
/// into a code section of their own after the image's last
/// ([`OVERFLOW`], added the first time), so that what grew in a section
/// whose end can't pass the next one's start (a later section holds a
/// pinned piece) goes where nothing is pinned; which it moved, sorted.
///
/// None moves where a sorted table is more than one piece (its pieces'
/// order must hold, [`unsorted_tables`](super::ImageFormat::unsorted_tables)),
/// or where the headers have no room for another section's header before
/// the first section. A piece doesn't move if it is pinned, data, in the
/// overflow already, or the first or last of a COFF group (the POGO
/// entry's groups are each a range from one to the other).
pub fn overflow(module: &mut Module<'_>, pieces: &[usize]) -> Vec<usize> {
    let FormatData::Pe(format) = &module.format else {
        return Vec::new();
    };
    if pieces.is_empty() || format.unsorted_tables {
        return Vec::new();
    }
    let existing = existing_overflow(format);
    let group = |k: usize| piece_format(module, k).map(|p| (p.output, p.group.as_deref()));
    let mut movable: Vec<usize> = pieces
        .iter()
        .copied()
        .filter(|&k| {
            let Some(p) = piece_format(module, k) else {
                return false;
            };
            let o = usize::from(p.output);
            let code = format
                .image
                .sections
                .get(o)
                .is_some_and(|s| s.characteristics & scn::CNT_CODE != 0)
                && format
                    .outputs
                    .get(o)
                    .is_some_and(|o| o.contents == OutputContents::Pieces);
            let bound = p.group.is_some()
                && (k.checked_sub(1).and_then(group) != group(k) || group(k + 1) != group(k));
            !p.pinned && code && Some(o) != existing && !bound
        })
        .collect();
    movable.sort_unstable();
    movable.dedup();
    let Some(source) = movable
        .first()
        .and_then(|&k| piece_format(module, k))
        .map(|p| usize::from(p.output))
    else {
        return Vec::new();
    };
    let Some(index) = overflow_section(module, source) else {
        return Vec::new();
    };
    for &k in &movable {
        if let Some(SectionFormat::Pe(p)) = module.sections.get_mut(k).map(|s| &mut s.format) {
            p.output = index;
        }
    }
    movable
}

/// The overflow section's index, if the image has one: its last.
fn existing_overflow(format: &ImageFormat<'_>) -> Option<usize> {
    let image = &format.image;
    image
        .sections
        .iter()
        .position(|s| s.name == OVERFLOW)
        .filter(|&i| i + 1 == image.sections.len())
}

/// Whether the image has room for another section's header before its
/// first section, and room for another section.
fn room_for_section(format: &ImageFormat<'_>) -> bool {
    let image = &format.image;
    let end = image.headers_end() + 40;
    let first = image.sections.first().map_or(0, |s| s.virtual_address);
    let room = u64::from(align_up(
        u32::try_from(end).unwrap_or(u32::MAX),
        image.headers.file_alignment.max(1),
    ))
    .max(u64::from(image.headers.size_of_headers));
    room <= u64::from(first) && image.sections.len() < 96
}

/// Whether `module` (an image's) has the overflow section ([`OVERFLOW`]),
/// or room to add it.
#[must_use]
pub fn can_overflow(module: &Module<'_>) -> bool {
    match &module.format {
        FormatData::Pe(format) => existing_overflow(format).is_some() || room_for_section(format),
        _ => false,
    }
}

/// The overflow section's index ([`OVERFLOW`]), added the first time like
/// output section `source` (a code section); `None` where there is no
/// room for it.
fn overflow_section(module: &mut Module<'_>, source: usize) -> Option<u16> {
    let FormatData::Pe(format) = &mut module.format else {
        return None;
    };
    if let Some(i) = existing_overflow(format) {
        return u16::try_from(i).ok();
    }
    if !room_for_section(format) {
        return None;
    }
    let from = format.image.sections.get(source)?;
    let section = model::Section {
        name: OVERFLOW,
        virtual_size: 0,
        virtual_address: 0,
        size_of_raw_data: 0,
        pointer_to_raw_data: 0,
        pointer_to_relocations: 0,
        pointer_to_linenumbers: 0,
        number_of_relocations: 0,
        number_of_linenumbers: 0,
        characteristics: from.characteristics,
        data: Cow::Borrowed(&[]),
    };
    let output = *format.outputs.get(source)?;
    format.image.sections.push(section);
    format.outputs.push(output);
    u16::try_from(format.image.sections.len() - 1).ok()
}

/// Makes section `k` of `module` (data layer 3 made in no piece: tables
/// that would have grown a pinned piece, [`OVERFLOW_TABLES`](crate::function::OVERFLOW_TABLES))
/// a piece of the overflow section ([`OVERFLOW`], added the first time,
/// like the image's first code section). False where the image has no
/// room for it, or no code section.
pub fn overflow_data(module: &mut Module<'_>, k: usize) -> bool {
    let FormatData::Pe(format) = &module.format else {
        return false;
    };
    let Some(source) = format
        .image
        .sections
        .iter()
        .position(|s| s.characteristics & scn::CNT_CODE != 0)
    else {
        return false;
    };
    let source = existing_overflow(format).unwrap_or(source);
    let Some(output) = overflow_section(module, source) else {
        return false;
    };
    let Some(section) = module.sections.get_mut(k) else {
        return false;
    };
    section.format = SectionFormat::Pe(PieceFormat {
        output,
        rva: 0,
        size: 0,
        module: None,
        group: None,
        sort: None,
        kinds: Vec::new(),
        pinned: false,
    });
    true
}

/// Places output section `pieces` from `address`, each `span(k)` long:
/// a pinned piece at its RVA, each other after the last at its alignment
/// (and on until none of its `places`, offsets and widths of fields a base
/// relocation patches, crosses a page), past any pinned piece it would
/// overlap (unless a sorted table is more
/// than one piece, [`unsorted_tables`](super::ImageFormat::unsorted_tables): moving a piece past
/// another would leave its entries out of order). Each piece's RVA (by the
/// order of `pieces`) and the end of the last.
///
/// # Errors
///
/// [`LowerError::Pinned`]: a pinned piece is before `address`, overlaps
/// the next pinned one, or a piece would have to go past it while a
/// sorted table is more than one piece; [`LowerError::Layout`]: an RVA
/// overflows.
fn place_pieces(
    module: &Module<'_>,
    pieces: &[usize],
    address: u32,
    places: &[Vec<(u32, u32)>],
    span: impl Fn(usize) -> Option<u32>,
) -> Result<(Vec<u32>, u32), LowerError> {
    // Pinned pieces keep their RVAs; each other piece goes after the last,
    // at its alignment, or past a pinned piece it would overlap.
    let mut pinned: Vec<(u32, u32)> = pieces
        .iter()
        .filter(|&&k| piece_format(module, k).is_some_and(|p| p.pinned))
        .map(|&k| {
            let rva = piece_format(module, k).map_or(0, |p| p.rva);
            Some((rva, rva.checked_add(span(k)?)?))
        })
        .collect::<Option<_>>()
        .ok_or(LowerError::Layout)?;
    pinned.sort_unstable();
    for pair in pinned.windows(2) {
        if pair[1].0 < pair[0].1 {
            return Err(LowerError::Pinned { rva: pair[1].0 });
        }
    }
    let keep_order = matches!(&module.format, FormatData::Pe(f) if f.unsorted_tables);
    let mut rvas = Vec::with_capacity(pieces.len());
    let mut cursor = address;
    let mut end = address;
    // (The first pinned piece that ends past the cursor: the cursor only
    // rises.)
    let mut next_pinned = 0;
    for &k in pieces {
        let size = span(k).ok_or(LowerError::Layout)?;
        let rva = match piece_format(module, k).filter(|p| p.pinned) {
            Some(p) => {
                if p.rva < address {
                    return Err(LowerError::Pinned { rva: p.rva });
                }
                p.rva
            }
            None => {
                let alignment = module.sections[k].alignment;
                let mut rva = align_up(cursor, alignment);
                // (Past each pinned piece it would overlap; and on until
                // none of its fields a base relocation patches crosses a
                // page.)
                loop {
                    if let Some(places) = places.get(k).filter(|p| !p.is_empty()) {
                        rva = super::raise::uncrossed(0, rva, alignment, places);
                    }
                    while pinned.get(next_pinned).is_some_and(|q| q.1 <= rva) {
                        next_pinned += 1;
                    }
                    let next = rva.checked_add(size).ok_or(LowerError::Layout)?;
                    match pinned.get(next_pinned) {
                        Some(q) if q.0 < next.max(rva.saturating_add(1)) => {
                            if keep_order {
                                return Err(LowerError::Pinned { rva: q.0 });
                            }
                            rva = align_up(q.1, alignment);
                        }
                        _ => break,
                    }
                }
                rva
            }
        };
        rvas.push(rva);
        let after = rva.checked_add(size).ok_or(LowerError::Layout)?;
        cursor = cursor.max(after);
        end = end.max(after);
    }
    Ok((rvas, end))
}

/// What a FIXUP record says of a reference to `id`: a function, or a
/// `LABEL` symbol (as the record it was raised from said, for a target no
/// symbol of the PDB named), else nothing.
fn fixup_flags(module: &Module<'_>, id: turbonop_isa::SymbolId) -> u16 {
    use turbonop_pdb::fixup::flags;
    match module.symbol(id).map(|s| &s.format) {
        Some(SymbolFormat::Pe(f)) => match f.kind {
            SymbolKind::Target { flags } => flags,
            SymbolKind::Debug(super::DebugSymbolKind::Procedure { .. }) => flags::FUNCTION,
            // (A public's flags: `cvpsfFunction`, 2.)
            SymbolKind::Debug(super::DebugSymbolKind::Public { flags: f }) if f & 2 != 0 => {
                flags::FUNCTION
            }
            _ => 0,
        },
        _ => 0,
    }
}

/// A piece, patched.
struct Patched {
    /// Its bytes.
    bytes: Vec<u8>,
    /// Its references' relocations, at their sites in the image.
    relocations: Vec<Relocation>,
    /// If its entries were sorted, and moved: their size, and each one's
    /// new index.
    order: Option<(u32, Vec<u32>)>,
}

/// Piece `k` lowered on its own: code assembled, its references to other
/// pieces relocations.
fn lower_piece(
    module: &Module<'_>,
    k: usize,
    piece: &PieceFormat<'_>,
    map: &'static RelocationMap,
) -> Result<Out, LowerError> {
    let section = &module.sections[k];
    let id = SectionId(u32::try_from(k).unwrap_or(u32::MAX));
    let too_large = || LowerError::TooLarge { section: id };
    Ok(match &section.contents {
        Contents::Code(code) => {
            let isa = module
                .isa
                .as_ref()
                .ok_or(LowerError::NoInstructionSet { section: id })?;
            let lowered = turbonop_isa_code::any::visit(
                isa,
                LowerCode {
                    code,
                    section: id,
                    map,
                    choices: &piece.kinds,
                },
            )?;
            Out {
                size: u32::try_from(lowered.bytes.len()).map_err(|_| too_large())?,
                bytes: lowered.bytes,
                uninitialized: false,
                labels: lowered.labels,
                relocations: lowered.relocations,
            }
        }
        Contents::Data(data) => Out {
            size: u32::try_from(data.bytes.len()).map_err(|_| too_large())?,
            bytes: data.bytes.clone(),
            uninitialized: false,
            labels: data
                .labels
                .iter()
                .map(|&(l, o)| (l, u64::from(o)))
                .collect(),
            relocations: Vec::new(),
        },
        Contents::Uninitialized(u) => Out {
            bytes: Vec::new(),
            size: u32::try_from(u.size).map_err(|_| too_large())?,
            uninitialized: true,
            labels: u.labels.clone(),
            relocations: Vec::new(),
        },
    })
}

/// Lowers one code piece, on its instruction set.
struct LowerCode<'a> {
    code: &'a AnyCode,
    section: SectionId,
    map: &'static RelocationMap,
    choices: &'a [KindChoice],
}

impl VisitCode for LowerCode<'_> {
    type Output = Result<code::LoweredSection, LowerError>;

    fn visit<I: AnyEncode>(self, isa: &I) -> Self::Output {
        let code = I::code(self.code).ok_or(LowerError::NoInstructionSet {
            section: self.section,
        })?;
        code::lower(isa, code, self.section, self.map, self.choices)
    }
}

/// Piece `k`'s fields a base relocation patches (its absolute references'
/// of 4 or 8 bytes): offsets and widths.
fn piece_places(
    module: &Module<'_>,
    outs: &[Out],
    map: &RelocationMap,
    k: usize,
) -> Vec<(u32, u32)> {
    let mut places = Vec::new();
    for r in &outs[k].relocations {
        if let Some(m) = map.mapping(r.kind)
            && super::raise::is_absolute(m)
            && matches!(m.addend.width(), 4 | 8)
        {
            places.push((r.offset, m.addend.width()));
        }
    }
    if let Contents::Data(data) = &module.sections[k].contents {
        for r in &data.references {
            if r.reference.relation == Relation::Address
                && let DataField::Width(w @ (4 | 8)) = r.field
            {
                places.push((r.offset, u32::from(w)));
            }
        }
    }
    places
}

/// The sites of every absolute reference, with their base relocation
/// types, sorted.
fn absolute_sites(
    module: &Module<'_>,
    outs: &[Out],
    rvas: &[u32],
    map: &RelocationMap,
) -> Vec<(u32, u8)> {
    let mut sites = Vec::new();
    let kind = |width: u32| match width {
        8 => Some(base_relocation_type::DIR64),
        4 => Some(base_relocation_type::HIGHLOW),
        _ => None,
    };
    for (k, out) in outs.iter().enumerate() {
        for r in &out.relocations {
            if let Some(m) = map.mapping(r.kind)
                && super::raise::is_absolute(m)
                && let Some(t) = kind(m.addend.width())
            {
                sites.push((rvas[k] + r.offset, t));
            }
        }
        if let Contents::Data(data) = &module.sections[k].contents {
            for r in &data.references {
                if r.reference.relation == Relation::Address
                    && let DataField::Width(w) = r.field
                    && let Some(t) = kind(u32::from(w))
                {
                    sites.push((rvas[k] + r.offset, t));
                }
            }
        }
    }
    sites.sort_unstable();
    sites
}

/// Piece `k`'s bytes, every reference's field written for the new
/// layout, and its entries sorted if it is a sorted table.
#[allow(clippy::too_many_arguments)]
fn patch(
    module: &Module<'_>,
    k: usize,
    out: &Out,
    rva: u32,
    piece: &PieceFormat<'_>,
    map: &RelocationMap,
    places: &NewPlaces<'_>,
    resolve: &(impl Fn(Referent) -> Option<u32> + Sync),
    flags_of: &(impl Fn(turbonop_isa::SymbolId) -> u16 + Sync),
    redirects: &[(u32, u32)],
) -> Result<Patched, LowerError> {
    let section = SectionId(u32::try_from(k).unwrap_or(u32::MAX));
    let mut bytes = out.bytes.clone();
    let mut relocations = Vec::with_capacity(out.relocations.len());
    let symbol_rva = |id: turbonop_isa::SymbolId| resolve(Referent::Symbol(id));
    for r in &out.relocations {
        let failed = || LowerError::Value {
            section,
            offset: u64::from(r.offset),
        };
        let mapping = map.mapping(r.kind).ok_or_else(failed)?;
        let field = bytes.get_mut(r.offset as usize..).ok_or_else(failed)?;
        let addend = mapping.addend.read(field).ok_or_else(failed)?;
        // (A branch out of reach goes to its thunk.)
        let thunk = redirects
            .binary_search_by_key(&r.offset, |x| x.0)
            .ok()
            .map(|i| redirects[i].1);
        let target = match thunk {
            Some(at) => at,
            None => symbol_rva(r.symbol).ok_or_else(failed)?,
        };
        let value =
            field_value(mapping, target, addend, rva + r.offset, places).ok_or_else(failed)?;
        // (Out of its field's reach, or not a multiple of what it counts in.)
        if !mapping.addend.write(field, value) {
            return Err(failed());
        }
        relocations.push(Relocation {
            site: rva + r.offset,
            kind: r.kind,
            target,
            flags: if thunk.is_some() {
                turbonop_pdb::fixup::flags::FUNCTION
            } else {
                flags_of(r.symbol)
            },
            in_code: true,
            thunk: thunk.is_some(),
        });
    }
    if let Contents::Data(data) = &module.sections[k].contents {
        for r in &data.references {
            let failed = || LowerError::Value {
                section,
                offset: u64::from(r.offset),
            };
            let (width, relative) = match r.field {
                DataField::Width(w) => (u32::from(w), false),
                DataField::Relative(w) => (u32::from(w), true),
                DataField::Instruction(_) => {
                    // (An instruction kept as data: its field as its
                    // relocation's type writes it.)
                    let kind = piece
                        .kinds
                        .iter()
                        .find(|c| c.label.is_none() && c.offset == r.offset)
                        .map(|c| c.kind)
                        .or_else(|| {
                            map.kind(r.field, r.reference.relation, r.reference.part)
                                .map(|m| m.kind)
                        })
                        .ok_or_else(failed)?;
                    let mapping = map.mapping(kind).ok_or_else(failed)?;
                    let Referent::Symbol(id) = r.reference.referent else {
                        return Err(failed());
                    };
                    let thunk = redirects
                        .binary_search_by_key(&r.offset, |x| x.0)
                        .ok()
                        .map(|i| redirects[i].1);
                    let (target, addend) = match thunk {
                        Some(at) => (at, 0),
                        None => (
                            resolve(r.reference.referent).ok_or_else(failed)?,
                            r.reference.addend,
                        ),
                    };
                    let site = rva + r.offset;
                    let value =
                        field_value(mapping, target, addend, site, places).ok_or_else(failed)?;
                    let field = bytes.get_mut(r.offset as usize..).ok_or_else(failed)?;
                    if !mapping.addend.write(field, value) {
                        return Err(failed());
                    }
                    relocations.push(Relocation {
                        site,
                        kind,
                        target,
                        flags: if thunk.is_some() {
                            turbonop_pdb::fixup::flags::FUNCTION
                        } else {
                            flags_of(id)
                        },
                        in_code: matches!(module.sections[k].kind, crate::SectionKind::Code),
                        thunk: thunk.is_some(),
                    });
                    continue;
                }
            };
            let target = i64::from(resolve(r.reference.referent).ok_or_else(failed)?);
            let site = i64::from(rva + r.offset);
            // (A base above 2^63, a kernel image's, wraps as the address
            // arithmetic does.)
            let base = i64::from_le_bytes(places.base.to_le_bytes());
            let point = target.wrapping_add(r.reference.addend);
            let value = match (r.reference.relation, relative) {
                (Relation::Address, false) => in_width(base.wrapping_add(point), width),
                (Relation::Address, true) => point - (site + i64::from(width)),
                (Relation::ImageRelative, false) => point,
                (Relation::SectionRelative, false) => {
                    let t = u32::try_from(target).map_err(|_| failed())?;
                    // (A thread-local's: from the TLS template's start, as
                    // in code.)
                    let start = match places.tls {
                        Some((start, end)) if (start..=end).contains(&t) => start,
                        _ => places.section_of(t).ok_or_else(failed)?.1,
                    };
                    point - i64::from(start)
                }
                (Relation::SectionIndex, false) => {
                    let (index, _) = places
                        .section_of(u32::try_from(target).map_err(|_| failed())?)
                        .ok_or_else(failed)?;
                    i64::from(index) + r.reference.addend
                }
                (Relation::Difference(other), false) => {
                    point - i64::from(resolve(other).ok_or_else(failed)?)
                }
                (Relation::FileOffset, false) => i64::from(
                    places
                        .file_offset(u32::try_from(point).map_err(|_| failed())?)
                        .ok_or_else(failed)?,
                ),
                _ => return Err(failed()),
            };
            if !fits(value, width) {
                return Err(failed());
            }
            let at = r.offset as usize;
            bytes
                .get_mut(at..at + width as usize)
                .ok_or_else(failed)?
                .copy_from_slice(&value.to_le_bytes()[..width as usize]);
            // Its relocation, if it has a type: the FIXUP stream's, where
            // the stream gave another than the map's first.
            let kind = piece
                .kinds
                .iter()
                .find(|c| c.label.is_none() && c.offset == r.offset)
                .map(|c| c.kind)
                .or_else(|| {
                    map.kind(r.field, r.reference.relation, r.reference.part)
                        .map(|m| m.kind)
                });
            if let (Some(kind), Referent::Symbol(id)) = (kind, r.reference.referent) {
                relocations.push(Relocation {
                    site: rva + r.offset,
                    kind,
                    target: u32::try_from(target).map_err(|_| failed())?,
                    flags: flags_of(id),
                    in_code: matches!(module.sections[k].kind, crate::SectionKind::Code),
                    thunk: false,
                });
            }
        }
    }
    let mut order = None;
    if let Some(sort) = piece.sort {
        let stride = sort.stride as usize;
        if stride < 4 {
            return Err(LowerError::Layout);
        }
        // A table whose entries are 5 bytes may end in padding; it stays.
        let whole = bytes.len() - bytes.len() % stride;
        let mut entries: Vec<(usize, &[u8])> = bytes[..whole].chunks(stride).enumerate().collect();
        entries.sort_by_key(|e| u32::from_le_bytes([e.1[0], e.1[1], e.1[2], e.1[3]]));
        if entries.iter().enumerate().any(|(i, e)| i != e.0) {
            // Each entry's new index, and its references with it.
            let mut new_index = vec![0u32; entries.len()];
            for (i, e) in entries.iter().enumerate() {
                new_index[e.0] = u32::try_from(i).map_err(|_| LowerError::Layout)?;
            }
            for r in &mut relocations {
                let at = (r.site - rva) as usize;
                if at < whole {
                    let to = new_index[at / stride] as usize * stride + at % stride;
                    r.site = rva + u32::try_from(to).map_err(|_| LowerError::Layout)?;
                }
            }
            relocations.sort_unstable_by_key(|r| r.site);
            order = Some((sort.stride, new_index));
        }
        let mut sorted: Vec<u8> = entries.iter().flat_map(|e| e.1.iter().copied()).collect();
        sorted.extend_from_slice(&bytes[whole..]);
        bytes = sorted;
    }
    Ok(Patched {
        bytes,
        relocations,
        order,
    })
}

/// The original image's base relocation table, if output section `i` held
/// it from its start.
fn original_base_relocations<'a>(format: &'a super::ImageFormat<'_>, i: usize) -> Option<&'a [u8]> {
    let d = format
        .image
        .directories
        .get(turbonop_pe_image::directory::BASERELOC)?;
    let s = format.image.sections.get(i)?;
    (d.address == s.virtual_address).then_some(())?;
    s.data.get(..d.size as usize)
}

/// A base relocation table's entries, page and offset and type, sorted
/// (`ABSOLUTE` padding aside); `None` if it doesn't read.
fn table_entries(table: &[u8]) -> Option<Vec<(u32, u16)>> {
    let mut out = Vec::new();
    let mut rest = table;
    while !rest.is_empty() {
        let page = u32::from_le_bytes(rest.get(..4)?.try_into().ok()?);
        let size = u32::from_le_bytes(rest.get(4..8)?.try_into().ok()?) as usize;
        let block = rest.get(8..size.max(8))?;
        for &[lo, hi] in block.as_chunks::<2>().0 {
            let e = u16::from_le_bytes([lo, hi]);
            if e >> 12 != 0 {
                out.push((page + u32::from(e & 0xFFF), e >> 12));
            }
        }
        rest = rest.get(size.max(8)..)?;
    }
    out.sort_unstable();
    Some(out)
}

/// What [`lay_out`] gives: each output section's place, each piece's RVA,
/// and the base relocations' table.
type LaidOut = (Vec<Placed>, Vec<u32>, Vec<u8>);

/// The layout: each output section after the last, as the format model's
/// `lay_out` places them; each piece at its alignment, its room for thunks
/// (`rooms`) after it. Each output section's place, each piece's RVA, and
/// the base relocations' table.
///
/// The table is made from where every piece is, those of sections after
/// it among them ([`overflow`]'s, after the original's last section): its
/// size, where it differs from the one laid out, is laid out again, until
/// they agree.
#[allow(clippy::too_many_arguments)]
fn lay_out(
    module: &Module<'_>,
    format: &super::ImageFormat<'_>,
    by_output: &[Vec<usize>],
    outs: &[Out],
    rooms: &[u32],
    places: &[Vec<(u32, u32)>],
    map: &RelocationMap,
    size_of_headers: u32,
    file_alignment: u32,
    section_alignment: u32,
) -> Result<LaidOut, LowerError> {
    let table = format
        .outputs
        .iter()
        .position(|o| o.contents == OutputContents::BaseRelocations);
    // (First the original's size, which a lowering as raised keeps: one
    // pass. A section after the table moves only by the change in its
    // size, rounded to the section alignment: a pass or two more.)
    let mut size = table
        .and_then(|i| original_base_relocations(format, i))
        .and_then(|o| u32::try_from(o.len()).ok());
    for _ in 0..8 {
        let (placed, piece_rvas) = lay_out_with(
            module,
            format,
            by_output,
            outs,
            rooms,
            places,
            size,
            size_of_headers,
            file_alignment,
            section_alignment,
        )?;
        let Some(i) = table else {
            return Ok((placed, piece_rvas, Vec::new()));
        };
        let sites = absolute_sites(module, outs, &piece_rvas, map);
        let mut bytes = base_relocation_table(&sites);
        // (Where the original's table says the same in other blocks, some
        // linkers' own: the original's, as it was.)
        if let Some(original) = original_base_relocations(format, i)
            && original != bytes
            && table_entries(original) == table_entries(&bytes)
        {
            bytes = original.to_vec();
        }
        let made = u32::try_from(bytes.len()).map_err(|_| LowerError::Layout)?;
        if size == Some(made) {
            return Ok((placed, piece_rvas, bytes));
        }
        size = Some(made);
    }
    Err(LowerError::Layout)
}

/// [`lay_out`], the base relocations' table `relocations` bytes long (0
/// before its size is known).
#[allow(clippy::too_many_arguments)]
fn lay_out_with(
    module: &Module<'_>,
    format: &super::ImageFormat<'_>,
    by_output: &[Vec<usize>],
    outs: &[Out],
    rooms: &[u32],
    places: &[Vec<(u32, u32)>],
    relocations: Option<u32>,
    size_of_headers: u32,
    file_alignment: u32,
    section_alignment: u32,
) -> Result<(Vec<Placed>, Vec<u32>), LowerError> {
    let mut placed = vec![Placed::default(); format.outputs.len()];
    let mut piece_rvas = vec![0u32; outs.len()];
    let mut address = align_up(size_of_headers, section_alignment);
    let mut offset = size_of_headers;
    for (i, output) in format.outputs.iter().enumerate() {
        let (extent, held) = match output.contents {
            OutputContents::Pieces => {
                let span = |k: usize| outs[k].size.checked_add(rooms[k]);
                let has_pinned = by_output[i]
                    .iter()
                    .any(|&k| piece_format(module, k).is_some_and(|p| p.pinned));
                // (Pinned pieces keep their section's place too: after a
                // section that shrank, a gap.)
                if has_pinned {
                    match format.image.sections.get(i).map(|s| s.virtual_address) {
                        Some(va) if va >= address => address = va,
                        _ => {
                            let first = by_output[i]
                                .iter()
                                .find_map(|&k| piece_format(module, k).filter(|p| p.pinned))
                                .map_or(address, |p| p.rva);
                            return Err(LowerError::Pinned { rva: first });
                        }
                    }
                }
                let (rvas, end) = place_pieces(module, &by_output[i], address, places, span)?;
                let mut held = 0;
                for (&k, &rva) in by_output[i].iter().zip(&rvas) {
                    piece_rvas[k] = rva;
                    let after = rva + span(k).ok_or(LowerError::Layout)?;
                    if !outs[k].uninitialized {
                        held = held.max(after - address);
                    }
                }
                (end - address, held)
            }
            OutputContents::BaseRelocations => {
                let size = relocations.unwrap_or(0);
                (size, size)
            }
        };
        // (Before a section with a pinned piece, one that shrank keeps
        // its old end in memory, so that the next starts where it did.)
        let mut extent = extent;
        if let Some(next) = by_output.get(i + 1)
            && next
                .iter()
                .any(|&k| piece_format(module, k).is_some_and(|p| p.pinned))
            && let Some(va) = format.image.sections.get(i + 1).map(|s| s.virtual_address)
            && let Some(end) = address.checked_add(extent)
            && align_up(end, section_alignment) < va
        {
            extent = va - address;
        }
        let raw = align_up(held, file_alignment);
        placed[i] = Placed {
            rva: address,
            extent,
            held,
            file_offset: if raw == 0 { 0 } else { offset },
        };
        offset = offset.checked_add(raw).ok_or(LowerError::Layout)?;
        address = align_up(
            address.checked_add(extent).ok_or(LowerError::Layout)?,
            section_alignment,
        );
    }
    Ok((placed, piece_rvas))
}

/// Piece `k`'s branches (ARM64's `BRANCH26`, `BRANCH19`, `BRANCH14`): each
/// one's offset, type, and symbol, by offset. Code's are its relocations;
/// data's (code kept as data), its references in instruction fields.
fn branches_of(
    module: &Module<'_>,
    k: usize,
    out: &Out,
    map: &RelocationMap,
) -> Vec<(u32, u16, turbonop_isa::SymbolId)> {
    let mut out_list: Vec<(u32, u16, turbonop_isa::SymbolId)> = out
        .relocations
        .iter()
        .filter(|r| thunks::is_branch(r.kind))
        .map(|r| (r.offset, r.kind, r.symbol))
        .collect();
    if let Contents::Data(data) = &module.sections[k].contents {
        for r in &data.references {
            if let (DataField::Instruction(_), Referent::Symbol(id)) =
                (r.field, r.reference.referent)
                && let Some(m) = map.kind(r.field, r.reference.relation, r.reference.part)
                && thunks::is_branch(m.kind)
            {
                out_list.push((r.offset, m.kind, id));
            }
        }
    }
    out_list.sort_unstable_by_key(|b| b.0);
    out_list
}

/// Each piece's room for thunks, by link.exe's rule: after a piece of code
/// that branches out of itself, 12 bytes for each place it branches to.
fn thunk_rooms(
    module: &Module<'_>,
    format: &super::ImageFormat<'_>,
    pieces: &[&PieceFormat<'_>],
    outs: &[Out],
) -> Vec<u32> {
    let Some(map) = relocation::coff(module.machine()) else {
        return vec![0; outs.len()];
    };
    // Each label's piece and offset.
    let mut places: Vec<(Label, usize, u64)> = outs
        .iter()
        .enumerate()
        .flat_map(|(k, o)| o.labels.iter().map(move |&(l, offset)| (l, k, offset)))
        .collect();
    places.sort_unstable_by_key(|p| p.0);
    // Where a symbol is: its piece and offset, or its RVA where it isn't
    // at a label.
    let place_of = |id: turbonop_isa::SymbolId| -> Option<(usize, u64)> {
        let s = module.symbol(id)?;
        match (&s.definition, &s.format) {
            (Definition::Label { label, .. }, _) => {
                let i = places.binary_search_by_key(label, |p| p.0).ok()?;
                Some((places[i].1, places[i].2))
            }
            (_, SymbolFormat::Pe(f)) => Some((usize::MAX, u64::from(f.rva))),
            _ => None,
        }
    };
    let mut rooms = vec![0; outs.len()];
    for (k, out) in outs.iter().enumerate() {
        let code = pieces[k].module.is_some()
            && format
                .image
                .sections
                .get(usize::from(pieces[k].output))
                .is_some_and(|s| s.characteristics & scn::CNT_CODE != 0);
        if !code {
            continue;
        }
        let mut targets: Vec<(usize, u64)> = branches_of(module, k, out, map)
            .into_iter()
            .filter_map(|(_, _, symbol)| place_of(symbol))
            .filter(|&(piece, offset)| piece != k || offset >= u64::from(out.size))
            .collect();
        targets.sort_unstable();
        targets.dedup();
        rooms[k] = thunks::THUNK * u32::try_from(targets.len()).unwrap_or(0);
    }
    rooms
}

/// Piece `k`'s format, if it is an image's piece.
fn piece_format<'a>(module: &'a Module<'_>, k: usize) -> Option<&'a PieceFormat<'a>> {
    match &module.sections.get(k)?.format {
        SectionFormat::Pe(p) => Some(p),
        _ => None,
    }
}
