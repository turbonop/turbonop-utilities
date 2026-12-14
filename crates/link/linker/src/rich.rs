//! The Rich header: between the DOS stub and the PE header, a list of the
//! tools that made the image's inputs (each object's `@comp.id`, with how
//! many objects each made) and the linker, XORed with a checksum. As
//! `link.exe` builds it (its `IMAGE::CbBuildProdidBlock`):
//!
//! - The list starts with the linker's own entry; each tool not seen yet is
//!   put at the front, walking the inputs as link.exe's pass 2 does
//!   ([`Resolved::walk`]); so the list is newest first, the linker last. An object without a
//!   `@comp.id` counts as 0, every import object as `0x00010000`.
//! - The checksum: the stub's length, plus each of its bytes rotated left
//!   by its offset (`e_lfanew` zero), plus each entry's ID rotated left by
//!   its count.
//! - After the entries and `Rich`, zero padding of 1 to 3 entries' room,
//!   `(checksum >> 5) % 3 + 1`, as many as fit in the headers without
//!   making them larger.

use crate::image_headers::headers_size;
use crate::link_exe::{
    CVTRES_COMP_ID, EXPORT_COMP_ID, IMPORT_COMP_ID, LINKER_COMP_ID, MERGED_RES_COMP_ID,
};
use crate::resolve::{FileKind, Resolved, Walked};

/// The DOS stub's length: where the Rich header starts.
#[allow(clippy::cast_possible_truncation)]
pub const STUB: u32 = crate::dos_stub::SIZE as u32;

/// The Rich header's entries (ID, count), in their order.
pub fn entries(r: &Resolved, resources: Option<&crate::resources::Rsrc>) -> Vec<(u32, u32)> {
    let id = |f: &crate::resolve::File| match &f.kind {
        FileKind::Object { object, .. } => object.comp_id.unwrap_or(0),
        FileKind::Import { .. } => IMPORT_COMP_ID,
    };
    let mut walk: Vec<u32> = Vec::new();
    // (Several .res files, an embedded manifest one of them: each but one
    // counts first, as cvtres merges them; then cvtres, for any resources;
    // then the export object.)
    if let Some(res) = resources {
        walk.extend(std::iter::repeat_n(
            MERGED_RES_COMP_ID,
            res.files_merged as usize,
        ));
        walk.push(CVTRES_COMP_ID);
    }
    // Any export table, even a .def's empty one, comes from an export object.
    if !r.config.exports.is_empty() || r.config.def.is_some() {
        walk.push(EXPORT_COMP_ID);
    }
    // (Each /GL object counts as the code generated for it, where it was, as
    // link.exe counts it; the object of that code doesn't.)
    let generated = |f: &crate::resolve::File| f.name == crate::resolve::LTCG_FILE;
    let generated_id = r.files.iter().find(|f| generated(f)).map(id);
    walk.extend(r.walk().into_iter().filter_map(|walked| match walked {
        Walked::Generated => generated_id,
        Walked::File(f) => {
            let file = &r.files[f as usize];
            (!generated(file)).then(|| id(file))
        }
    }));
    let mut seen: Vec<(u32, u32)> = Vec::new();
    for v in walk {
        match seen.iter_mut().find(|e| e.0 == v) {
            Some(e) => e.1 += 1,
            None => seen.push((v, 1)),
        }
    }
    seen.reverse();
    seen.push((LINKER_COMP_ID, 1));
    seen
}

/// The checksum of the stub (`dos`, as given: link.exe's own with its
/// `e_lfanew` zero; padded to 8 bytes) and `entries`.
pub fn key(dos: &[u8], entries: &[(u32, u32)]) -> u32 {
    let mut k = crate::n32(dos.len());
    for (i, &b) in dos.iter().enumerate() {
        k = k.wrapping_add(u32::from(b).rotate_left(crate::n32(i)));
    }
    for &(id, count) in entries {
        k = k.wrapping_add(id.rotate_left(count & 0xFF));
    }
    k
}

/// How many empty entries of padding follow, for `entries` entries after
/// a stub of `stub` bytes in headers with `sections` section headers,
/// aligned to `file_align`.
pub fn padding(
    key: u32,
    stub: u32,
    entries: usize,
    sections: usize,
    is64: bool,
    file_align: u32,
) -> u32 {
    let wanted = (key >> 5) % 3 + 1;
    let rich = crate::n32(entries) * 8 + 0x18;
    let used = stub + rich + crate::n32(headers_size(is64, sections));
    // The headers' end (less one), rounded down to the file alignment:
    // the aligned headers' size, less one alignment.
    let end = used - 1;
    let aligned = end - end % file_align.max(1);
    let room = (file_align + aligned).saturating_sub(used) / 8;
    wanted.min(room)
}

/// The PE header's offset after a stub of `stub` bytes and a Rich header
/// of `entries` and `padding`.
pub fn pe_offset(stub: u32, entries: usize, padding: u32) -> u32 {
    stub + (crate::n32(entries) + padding) * 8 + 0x18
}

/// Writes the Rich header at the start of `out` (after the stub).
pub fn write(out: &mut [u8], entries: &[(u32, u32)], key: u32) {
    let mut at = 0;
    let mut put = |out: &mut [u8], v: u32| {
        out[at..at + 4].copy_from_slice(&v.to_le_bytes());
        at += 4;
    };
    put(out, u32::from_le_bytes(*b"DanS") ^ key);
    put(out, key);
    put(out, key);
    put(out, key);
    for &(id, count) in entries {
        put(out, id ^ key);
        put(out, count ^ key);
    }
    put(out, u32::from_le_bytes(*b"Rich"));
    put(out, key);
}
