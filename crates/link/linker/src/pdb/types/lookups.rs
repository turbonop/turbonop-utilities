//! What building a module looks up in the PDB's types.

use turbonop_codeview::symbols::kind as symbol_kind;
use turbonop_codeview::types::{TypeIndex, leaf};
use turbonop_pdb_write::merge::{self, MergedIndex};

/// What building a module looks up in the types: an id's function type
/// (LF_FUNC_ID's and LF_MFUNC_ID's: at 8), and whether a typedef names its
/// own tag; taken from the merged records when made (which then needn't
/// be kept: they're written and given back while the modules are built),
/// or, for those the merge knows by hash alone, the last PDB's (read one by
/// one, when wanted).
pub struct TypeLookups<'a> {
    /// How many types and ids the last PDB has ([`merge::Merged::known`]).
    known: [u32; 2],
    func_types: Vec<MergedIndex>,
    /// The merged types' tags' names' hashes.
    tags: merge::TypeTags,
    last_tpi: Option<turbonop_pdb::tpi::LazyTypeStream<'a, 'a>>,
    last_ipi: Option<turbonop_pdb::tpi::LazyTypeStream<'a, 'a>>,
}

impl<'a> TypeLookups<'a> {
    pub fn new(
        merged: &mut merge::Merged,
        last: Option<&'a turbonop_pdb::Msf<'a>>,
    ) -> TypeLookups<'a> {
        let func_types: Vec<MergedIndex> = turbonop_par::map(&merged.ids.offsets, 1 << 14, |&o| {
            let r = &merged.ids.records[o as usize..];
            let kind = u16::from_le_bytes([r[2], r[3]]);
            if matches!(kind, leaf::LF_FUNC_ID | leaf::LF_MFUNC_ID) && r.len() >= 12 {
                MergedIndex::new(u32::from_le_bytes([r[8], r[9], r[10], r[11]]))
            } else {
                MergedIndex::NONE
            }
        });
        let stream = |n: u32| last.and_then(|m| turbonop_pdb::tpi::LazyTypeStream::new(m, n).ok());
        TypeLookups {
            known: merged.known,
            func_types,
            tags: std::mem::take(&mut merged.tags),
            last_tpi: stream(2),
            last_ipi: stream(4),
        }
    }

    /// Id `id`'s function type, if it has one.
    pub fn func_type(&self, id: MergedIndex) -> MergedIndex {
        let Some(i) = id.record() else {
            return MergedIndex::NONE;
        };
        match i.checked_sub(self.known[1]) {
            Some(i) => self.func_types.get(i as usize).copied().unwrap_or_default(),
            None => self
                .last_ipi
                .as_ref()
                .and_then(|s| {
                    s.with_record(TypeIndex(id.raw()), |r| {
                        (matches!(r.kind, leaf::LF_FUNC_ID | leaf::LF_MFUNC_ID)
                            && r.data.len() >= 8)
                            .then(|| {
                                MergedIndex::new(u32::from_le_bytes([
                                    r.data[4], r.data[5], r.data[6], r.data[7],
                                ]))
                            })
                    })
                })
                .flatten()
                .unwrap_or_default(),
        }
    }

    /// Whether global record `g` is kept: typedefs of a tag to its own name
    /// (`typedef enum X X`) aren't globals in link.exe's PDBs (the type has
    /// the name).
    pub fn wanted(&self, g: &[u8]) -> bool {
        if g.len() < 12 || u16::from_le_bytes([g[2], g[3]]) != symbol_kind::S_UDT {
            return true;
        }
        let ti = MergedIndex::new(u32::from_le_bytes([g[4], g[5], g[6], g[7]]));
        let Some(i) = ti.record() else {
            return true;
        };
        // (A known type: the last PDB's record, whole.)
        let Some(i) = i.checked_sub(self.known[0]) else {
            let name = &g[8..];
            let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(name.len())];
            let whole = self.last_tpi.as_ref().and_then(|s| {
                s.with_record(TypeIndex(ti.raw()), |r| {
                    let mut w = Vec::with_capacity(4 + r.data.len());
                    w.extend_from_slice(&crate::n16(2 + r.data.len()).to_le_bytes());
                    w.extend_from_slice(&r.kind.to_le_bytes());
                    w.extend_from_slice(r.data);
                    w
                })
            });
            return whole.is_none_or(|w| {
                turbonop_pdb_write::streams::tag_name(&w).is_none_or(|n| n != name)
            });
        };
        // (Its name: up to its NUL, or all of it.)
        match self.tags.of(i as usize) {
            Some(hash) => {
                let name = &g[8..];
                let name = &name[..memchr::memchr(0, name).unwrap_or(name.len())];
                hash != merge::name_hash(name)
            }
            None => true,
        }
    }

    /// The records of `buffer` (a module's globals) kept (see
    /// [`TypeLookups::wanted`]).
    pub fn filtered(&self, buffer: &[u8]) -> Vec<u8> {
        let mut kept = Vec::with_capacity(buffer.len());
        for g in turbonop_pdb_write::gsi::records(buffer) {
            if self.wanted(g) {
                kept.extend_from_slice(g);
            }
        }
        kept
    }
}
