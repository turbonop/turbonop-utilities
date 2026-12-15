//! The image's counts of its objects: the Rich header's and the VC_FEATURE
//! record's, for a patch that adds or removes one.

use super::changes::Found;
use super::image::{LastImage, debug_entries_of};
use super::last_link::LastLink;
use super::objects::key_of;
use super::patcher::file_offset;
use super::{Declined, Write};
use crate::address::Rva;
use crate::image_headers::{NEW_HEADER_OFFSET_FIELD, headers_size, u32_at};
use crate::incremental::SectionState;
use crate::link_exe::{
    CVTRES_COMP_ID, EXPORT_COMP_ID, IMPORT_COMP_ID, LINKER_COMP_ID, MERGED_RES_COMP_ID,
};
use crate::rich;
use turbonop_pe_image::{debug_type, directory};

/// The Rich header's entries, but the linker's own: each a compiler, and how
/// many it counts.
type Entries = Vec<(u32, u32)>;

/// The image's counts, counted again.
#[derive(Default)]
pub(super) struct Recounted {
    pub writes: Vec<Write>,
    /// The Rich header's padding, if it or the header's entries are others
    /// than they were: the PE header is to be moved after it.
    pub padding: Option<u32>,
}

/// One object more, or fewer, in the VC_FEATURE record's counts.
struct Object {
    comp_id: Option<u32>,
    feat_00: Option<u32>,
    added: bool,
}

/// Counts what `found` added to the link or removed from it, as a full link
/// counts it.
pub(super) fn recounted(
    last: &LastLink<'_>,
    found: &Found,
    image: &mut LastImage,
) -> Result<Recounted, Declined> {
    let sections = &last.state.sections;
    let added = last.inputs.added().map(|path| key_of(path));
    let added = found.objects.iter().find(|r| Some(r.key) == added);
    let imports = crate::n32(found.new_imports().len());
    if let Some(removed) = &found.removed {
        let walk = found.walk.as_ref();
        let mut now = walk
            .ok_or("an object removed, but the walk not run")?
            .rich
            .clone();
        now.pop();
        let object = Object {
            comp_id: (removed.references.comp_id != 0).then_some(removed.references.comp_id),
            feat_00: (removed.references.feat_00 != u32::MAX).then_some(removed.references.feat_00),
            added: false,
        };
        return recount(image, sections, Some(&object), |entries| {
            *entries = now;
            Ok(())
        });
    }
    if let Some(changed) = added {
        let object = Object {
            comp_id: changed.object.comp_id,
            feat_00: changed.object.feat_00,
            added: true,
        };
        return recount(image, sections, Some(&object), |entries| {
            if imports > 0 {
                count_imports(entries, imports)?;
            }
            // (The walk starts with the command line's last object: its
            // compiler's entry moves to the end, one more.)
            let id = object.comp_id.unwrap_or(0);
            let i = entries.iter().position(|e| e.0 == id);
            let (_, count) = entries.remove(i.ok_or("its compiler not in the Rich header")?);
            entries.push((id, count + 1));
            Ok(())
        });
    }
    if imports > 0 {
        return recount(image, sections, None, |entries| {
            count_imports(entries, imports)
        });
    }
    Ok(Recounted::default())
}

/// Counts `more` imports.
fn count_imports(entries: &mut Entries, more: u32) -> Result<(), Declined> {
    let mut entries = entries.iter_mut();
    let imports = entries.find(|e| e.0 == IMPORT_COMP_ID);
    imports.ok_or("the Rich header counts no imports")?.1 += more;
    Ok(())
}

/// Counts again the image's Rich header (its entries through `edit`) and its
/// VC_FEATURE record (with `object`). Declines if the PE header would have to
/// move and has no room to, or if the image counts resources or exports (they
/// come first in the walk).
fn recount(
    image: &mut LastImage,
    sections: &[SectionState],
    object: Option<&Object>,
    edit: impl FnOnce(&mut Entries) -> Result<(), Declined>,
) -> Result<Recounted, Declined> {
    const UNREAD: &str = "the last image's headers aren't read";
    let (head, headers) = image.headers()?;
    let pe = headers.pe;
    let stub = rich::STUB as usize;
    if pe < rich::pe_offset(rich::STUB, 0, 0) as usize {
        return Err("its Rich header isn't the link's".into());
    }
    // (A `/STUB`'s: a full link counts it.)
    let dos = crate::dos_stub::dos_header();
    let after = NEW_HEADER_OFFSET_FIELD + 4;
    if head[..NEW_HEADER_OFFSET_FIELD] != dos[..NEW_HEADER_OFFSET_FIELD]
        || head[after..stub] != dos[after..]
    {
        return Err("its stub isn't link.exe's".into());
    }
    let rich_at = rich_header(&head, pe).ok_or("no Rich header")?;
    let key = u32_at(&head, rich_at + 4).ok_or(UNREAD)?;
    let mut entries: Entries = (stub + 16..rich_at)
        .step_by(8)
        .map(|at| Some((u32_at(&head, at)? ^ key, u32_at(&head, at + 4)? ^ key)))
        .collect::<Option<_>>()
        .ok_or(UNREAD)?;
    let entries_were = entries.len();
    let first = [CVTRES_COMP_ID, EXPORT_COMP_ID, MERGED_RES_COMP_ID];
    if entries.iter().any(|e| first.contains(&e.0))
        || entries.last().is_none_or(|e| e.0 != LINKER_COMP_ID)
    {
        return Err("its Rich header counts resources or exports".into());
    }
    let linker = entries.pop().ok_or("no Rich header")?;
    edit(&mut entries)?;
    entries.push(linker);
    let key_now = rich::key(&dos, &entries);
    // (Other padding, as the key now has it, or fewer entries: the PE header
    // and the section headers moved after them, if they still fit before the
    // first section.)
    let padding_now = rich::padding(
        key_now,
        rich::STUB,
        entries.len(),
        headers.sections,
        headers.is_64,
        u32_at(&head, headers.file_alignment()).ok_or(UNREAD)?,
    );
    let pe_now = rich::pe_offset(rich::STUB, entries.len(), padding_now) as usize;
    let end = pe_now + headers_size(headers.is_64, headers.sections);
    let starts = sections.iter().map(|s| s.file_offset as usize);
    let moves = pe_now != pe;
    if entries.len() > entries_were || moves && end > starts.filter(|&at| at > 0).min().unwrap_or(0)
    {
        return Err("the Rich header's padding would change".into());
    }
    let mut bytes = vec![0u8; rich_at + 8 - stub];
    rich::write(&mut bytes, &entries, key_now);
    let mut writes = vec![(stub, bytes)];
    if let Some(object) = object {
        let rva = u32_at(&head, headers.directory(directory::DEBUG)).ok_or(UNREAD)?;
        let size = u32_at(&head, headers.directory_size(directory::DEBUG)).ok_or(UNREAD)?;
        if size > 0 {
            let at = file_offset(sections, Rva::new(rva))
                .ok_or("the debug directory outside the file")?;
            writes.extend(feature_counts(image, (at, size), object)?);
        }
    }
    Ok(Recounted {
        writes,
        padding: moves.then_some(padding_now),
    })
}

/// Where the Rich header's "Rich" is, in an image's start, before its PE
/// header at `pe`: its key and the padding follow.
pub(super) fn rich_header(head: &[u8], pe: usize) -> Option<usize> {
    let mut places = (rich::STUB as usize..pe.saturating_sub(4)).step_by(4);
    places.find(|&at| head.get(at..at + 4) == Some(b"Rich"))
}

/// The VC_FEATURE record's five counts, with `object` added or taken away
/// (`directory`: the debug directory's place in the file, and its size).
fn feature_counts(
    image: &mut LastImage,
    directory: (usize, u32),
    object: &Object,
) -> Result<Vec<Write>, Declined> {
    const COUNTS: usize = 5;
    let mut writes = Vec::new();
    let entries = image.read(directory.0 as u64, directory.1 as usize)?;
    for entry in debug_entries_of(&entries) {
        let size = entry.size_of_data.get() as usize;
        if entry.kind.get() != debug_type::VC_FEATURE || size != 4 * COUNTS {
            continue;
        }
        let at = entry.pointer_to_raw_data.get();
        let was = image.read(u64::from(at), size)?;
        let of_object = crate::write::vc_feature_counts(object.comp_id, object.feat_00);
        let counts = was.as_chunks::<4>().0.iter().zip(of_object);
        let counts = counts.flat_map(|(was, n)| {
            let was = u32::from_le_bytes(*was);
            let now = match object.added {
                true => was.wrapping_add(n),
                false => was.wrapping_sub(n),
            };
            now.to_le_bytes()
        });
        writes.push((at as usize, counts.collect()));
    }
    Ok(writes)
}
