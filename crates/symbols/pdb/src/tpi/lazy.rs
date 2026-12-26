//! Single records of a type stream, read from the file as they are asked
//! for.

use turbonop_codeview::types::{TypeIndex, TypeRecord};
use turbonop_core::{Reader, Result};

use super::*;

/// The most bytes [`LazyTypeStream::with_record`] reads for a record (from
/// the index entry before it to the next): MSVC and LLVM index every 8 KB.
const MAX_LAZY_READ: u32 = 1 << 20;

/// A TPI or IPI stream read a record at a time: its header and its hash
/// stream's index, then, for each lookup, only the records from the index
/// entry before it to the next (a few KB). For a few lookups in a large
/// PDB, whose type stream would take longer to read whole than they.
pub struct LazyTypeStream<'m, 'data> {
    msf: &'m Msf<'data>,
    stream: u32,
    pub(super) header: TpiHeader,
    /// (type index, offset), sorted.
    pub(super) index: Vec<(u32, u32)>,
}

impl<'m, 'data> LazyTypeStream<'m, 'data> {
    /// Stream `stream` (the TPI or IPI) of `msf`, and its hash stream's
    /// index.
    pub fn new(msf: &'m Msf<'data>, stream: u32) -> Result<Self> {
        let header = read_header(msf, stream)?;
        let hash = u32::from(header.hash_stream_index.get());
        let b = &header.index_offset_buffer;
        let mut index = Vec::new();
        if hash != u32::from(SN_NIL) && msf.stream_size(hash).is_some() {
            let data = msf.read(hash, u64::from(b.offset.get()), u64::from(b.length.get()))?;
            let n = (data.len() / size_of::<TypeIndexOffset>()) as u64;
            let entries: &[TypeIndexOffset] = read_slice_at(&data, 0, n).unwrap_or(&[]);
            index = entries
                .iter()
                .map(|e| (e.type_index.get(), e.offset.get()))
                .collect();
            // (A hostile index out of order is no index.)
            if !index.is_sorted() {
                index.clear();
            }
        }
        Ok(Self {
            msf,
            stream,
            header,
            index,
        })
    }

    /// Reads record `ti` and gives it to `f`: `None` if there is no such
    /// record, or reaching it would mean reading more than a megabyte (a
    /// stream without an index).
    pub fn with_record<R>(&self, ti: TypeIndex, f: impl FnOnce(TypeRecord<'_>) -> R) -> Option<R> {
        let (begin, end) = (
            self.header.type_index_begin.get(),
            self.header.type_index_end.get(),
        );
        if ti.0 < begin || ti.0 >= end {
            return None;
        }
        let i = self.index.partition_point(|e| e.0 <= ti.0);
        let (mut cur, from) = i.checked_sub(1).map_or((begin, 0), |i| self.index[i]);
        let to = self
            .index
            .get(i)
            .map_or(self.header.type_record_bytes.get(), |e| e.1);
        let len = to.checked_sub(from).filter(|&n| n <= MAX_LAZY_READ)?;
        let start = u64::from(self.header.header_size.get()) + u64::from(from);
        let data = self.msf.read(self.stream, start, u64::from(len)).ok()?;
        let mut r = Reader::new(&data);
        loop {
            let rec = TypeRecord::read(&mut r).ok()?;
            if cur == ti.0 {
                return Some(f(rec));
            }
            cur = cur.checked_add(1)?;
        }
    }
}
