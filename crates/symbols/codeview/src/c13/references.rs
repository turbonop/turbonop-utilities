//! What a module takes from others: ids across modules
//! (`DEBUG_S_CROSSSCOPEIMPORTS`), metadata tokens, and merged assemblies.

use turbonop_core::Reader;

use super::{Error, padding};
use crate::lines::subsection;

/// One module's ids that this one uses (`CrossScopeReferences`), in a
/// cross-scope imports subsection.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CrossScopeImport {
    /// The other module: its name's offset in the string table
    /// (`externalScope`).
    pub module: u32,
    /// The ids, the other module's (not indices into this one's).
    pub ids: Vec<u32>,
}

/// Reads a cross-scope imports subsection's contents
/// (`DEBUG_S_CROSSSCOPEIMPORTS`).
pub fn cross_scope_imports(data: &[u8]) -> Result<Vec<CrossScopeImport>, Error> {
    let kind = subsection::DEBUG_S_CROSSSCOPEIMPORTS;
    let mut r = Reader::new(data);
    let mut out = Vec::new();
    while !r.is_empty() {
        let truncated = |r: &Reader<'_>| Error::Truncated {
            kind,
            at: r.position(),
        };
        let module = r.u32_le().map_err(|_| truncated(&r))?;
        let n = r.u32_le().map_err(|_| truncated(&r))? as usize;
        if n > r.remaining().len() / 4 {
            return Err(truncated(&r));
        }
        let mut ids = Vec::with_capacity(n);
        for _ in 0..n {
            ids.push(r.u32_le().map_err(|_| truncated(&r))?);
        }
        out.push(CrossScopeImport { module, ids });
    }
    Ok(out)
}

/// Appends cross-scope imports.
pub fn write_cross_scope_imports(imports: &[CrossScopeImport], out: &mut Vec<u8>) {
    for i in imports {
        out.extend_from_slice(&i.module.to_le_bytes());
        out.extend_from_slice(&(i.ids.len() as u32).to_le_bytes());
        for id in &i.ids {
            out.extend_from_slice(&id.to_le_bytes());
        }
    }
}

/// Reads pairs of 4-byte values: cross-scope exports
/// (`DEBUG_S_CROSSSCOPEEXPORTS`: each a local id, an index in this
/// module, and the global id it is exported as).
pub fn pairs(kind: u32, data: &[u8]) -> Result<Vec<(u32, u32)>, Error> {
    if !data.len().is_multiple_of(8) {
        return Err(Error::Malformed {
            kind,
            at: data.len() / 8 * 8,
        });
    }
    Ok(data
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| {
            (
                u32::from_le_bytes([c[0], c[1], c[2], c[3]]),
                u32::from_le_bytes([c[4], c[5], c[6], c[7]]),
            )
        })
        .collect())
}

pub(super) fn write_pairs(pairs: &[(u32, u32)], out: &mut Vec<u8>) {
    for &(a, b) in pairs {
        out.extend_from_slice(&a.to_le_bytes());
        out.extend_from_slice(&b.to_le_bytes());
    }
}

/// A metadata-token map (`DEBUG_S_FUNC_MDTOKEN_MAP`,
/// `DEBUG_S_TYPE_MDTOKEN_MAP`): a count, that many pairs, and data after
/// them (which cvdump prints as raw bytes).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TokenMap<'a> {
    /// The pairs: an id or offset, and a token (its top bit set) or an
    /// offset.
    pub entries: Vec<(u32, u32)>,
    /// What follows them.
    pub rest: &'a [u8],
}

impl<'a> TokenMap<'a> {
    /// Reads a token map's contents.
    pub fn parse(kind: u32, data: &'a [u8]) -> Result<Self, Error> {
        let mut r = Reader::new(data);
        let n = r.u32_le().map_err(|_| Error::Truncated { kind, at: 0 })? as usize;
        let len = n
            .checked_mul(8)
            .filter(|&l| l <= r.remaining().len())
            .ok_or(Error::Truncated { kind, at: 4 })?;
        let entries = pairs(kind, &data[4..4 + len])?;
        Ok(Self {
            entries,
            rest: &data[4 + len..],
        })
    }

    /// Appends the contents.
    pub fn write(&self, out: &mut Vec<u8>) {
        out.extend_from_slice(&(self.entries.len() as u32).to_le_bytes());
        write_pairs(&self.entries, out);
        out.extend_from_slice(self.rest);
    }
}

/// One assembly in a merged assembly input subsection
/// (`DEBUG_S_MERGED_ASSEMBLYINPUT`), as cvdump reads it.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct MergedAssembly<'a> {
    /// Its time stamp.
    pub timestamp: u32,
    /// Its index, with the top bit set if it has a PDB.
    pub index: u32,
    /// Its version's bytes (after their 2-byte size, which counts itself).
    pub version: &'a [u8],
    /// Its name.
    pub name: &'a [u8],
}

/// Reads a merged assembly input subsection's contents: entries, each
/// padded to 4 bytes with zeros.
pub fn merged_assemblies(data: &[u8]) -> Result<Vec<MergedAssembly<'_>>, Error> {
    let kind = subsection::DEBUG_S_MERGED_ASSEMBLYINPUT;
    let mut r = Reader::new(data);
    let mut out = Vec::new();
    while !r.is_empty() {
        let at = r.position();
        let truncated = |_| Error::Truncated { kind, at };
        let timestamp = r.u32_le().map_err(truncated)?;
        let index = r.u32_le().map_err(truncated)?;
        let size = usize::from(r.u16_le().map_err(truncated)?);
        let version = r
            .bytes(size.checked_sub(2).ok_or(Error::Malformed { kind, at })?)
            .map_err(truncated)?;
        let name = r.cstr().map_err(truncated)?;
        let pad = r.bytes(padding(r.position() - at)).map_err(truncated)?;
        if pad.iter().any(|&b| b != 0) {
            return Err(Error::Malformed { kind, at });
        }
        out.push(MergedAssembly {
            timestamp,
            index,
            version,
            name,
        });
    }
    Ok(out)
}

/// Appends merged assembly input.
pub fn write_merged_assemblies(entries: &[MergedAssembly<'_>], out: &mut Vec<u8>) {
    for e in entries {
        let start = out.len();
        out.extend_from_slice(&e.timestamp.to_le_bytes());
        out.extend_from_slice(&e.index.to_le_bytes());
        out.extend_from_slice(&((e.version.len() + 2) as u16).to_le_bytes());
        out.extend_from_slice(e.version);
        out.extend_from_slice(e.name);
        out.push(0);
        out.resize(out.len() + padding(out.len() - start), 0);
    }
}
