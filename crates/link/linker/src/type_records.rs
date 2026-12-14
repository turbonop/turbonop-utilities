//! Objects' type records (`.debug$T`, `.debug$P`), as they are in their sections.

use turbonop_codeview::types::leaf;
use turbonop_pdb_write::merge;

/// The whole records of a `.debug$T` or `.debug$P` section.
pub(crate) fn type_records(data: &'static [u8]) -> Vec<&'static [u8]> {
    let records = merge::ObjectRecords::of_section(data);
    let mut out = Vec::with_capacity(records.len());
    out.extend(records.iter());
    out
}

/// A precompiled header's signature: its `.debug$P` records'
/// `LF_ENDPRECOMP`'s.
pub(crate) fn header_signature(recs: &[&[u8]]) -> Option<u32> {
    let end = recs.iter().find(|x| kind_of(x) == leaf::LF_ENDPRECOMP)?;
    (end.len() >= 8).then(|| u32::from_le_bytes([end[4], end[5], end[6], end[7]]))
}

pub(crate) fn kind_of(rec: &[u8]) -> u16 {
    u16::from_le_bytes([rec[2], rec[3]])
}
