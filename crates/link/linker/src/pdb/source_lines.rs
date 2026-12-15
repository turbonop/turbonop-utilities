//! The kept UDTs' source lines, as link.exe writes them:
//! `LF_UDT_MOD_SRC_LINE`, the file's name in `/names`, and the module (the
//! first object of the record's source).

use turbonop_codeview::types::leaf;
use turbonop_pdb_write::StringTable;
use turbonop_pdb_write::dbi::ModuleId;
use turbonop_pdb_write::merge::{Merged, SourceLine};

/// Adds the source lines of `merged` to its ids, their files' names put in
/// `names`; `source_module`: each type source's module.
pub fn add(merged: &mut Merged, names: &mut StringTable, source_module: &[ModuleId]) {
    /// A record's size.
    const SIZE: usize = 20;
    let lines = std::mem::take(&mut merged.src_lines);
    let line_names = std::mem::take(&mut merged.src_names);
    let ids = &mut merged.ids;
    ids.offsets.reserve(lines.len());
    ids.hashes.reserve(lines.len());
    ids.sources.reserve(lines.len());
    ids.records.reserve(lines.len() * SIZE);
    // (The last name's offset kept: a run of lines names one file.)
    let mut last: Option<(std::ops::Range<u32>, u32)> = None;
    for SourceLine {
        udt,
        file,
        line,
        source,
    } in lines
    {
        let module = source_module
            .get(source as usize)
            .copied()
            .unwrap_or_default();
        let name = match &last {
            Some((r, name)) if *r == file => *name,
            _ => {
                let name = names.insert(&line_names[file.start as usize..file.end as usize]);
                last = Some((file, name));
                name
            }
        };
        // (Made in place, at the records' end: no record of its own.)
        let mut n = [0u8; SIZE];
        n[0..2].copy_from_slice(&crate::n16(SIZE - 2).to_le_bytes());
        n[2..4].copy_from_slice(&leaf::LF_UDT_MOD_SRC_LINE.to_le_bytes());
        n[4..8].copy_from_slice(&udt.to_le_bytes());
        n[8..12].copy_from_slice(&name.to_le_bytes());
        n[12..16].copy_from_slice(&line.to_le_bytes());
        n[16..18].copy_from_slice(&module.number().to_le_bytes());
        n[18..20].copy_from_slice(&[leaf::LF_PAD2, leaf::LF_PAD1]);
        ids.offsets.push(crate::n32(ids.records.len()));
        ids.hashes.push(turbonop_pdb_write::streams::type_hash(&n));
        ids.sources.push(source);
        ids.records.extend_from_slice(&n);
    }
}
