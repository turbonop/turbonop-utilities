//! What the regions about the last link's PDB have alike: the PDB they go
//! with, first, and their bytes' reader.

use crate::identity::Identity;
use crate::ilk::Side;

/// Which PDB a side file (the records' hashes, the modules' globals) is
/// of: its GUID and age. (An in-place update keeps the GUID; the age tells
/// one update's PDB from the next's.)
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PdbKey {
    pub guid: [u8; 16],
    pub age: u32,
}

/// A side file's header: its magic, the PDB's key.
pub(super) fn side_header(magic: &[u8; 8], key: PdbKey) -> [u8; 28] {
    let mut h = [0u8; 28];
    h[..8].copy_from_slice(magic);
    h[8..24].copy_from_slice(&key.guid);
    h[24..].copy_from_slice(&key.age.to_le_bytes());
    h
}

/// The side file `data`'s contents after its header, if it is `magic`'s
/// and `key`'s PDB's.
pub(super) fn side_contents<'a>(data: &'a [u8], magic: &[u8; 8], key: PdbKey) -> Option<&'a [u8]> {
    let (head, rest) = data.split_first_chunk::<28>()?;
    (*head == side_header(magic, key)).then_some(rest)
}

/// Writes a side file: whole (`append` empty: `whole`, after the header;
/// none, if `whole` says there is none),
/// or, if it is the PDB `append`'s key names', the bytes `tail` appended
/// to it. Either way the header (the PDB's key, `key`) is written last, so
/// that a link cut short leaves a file of no PDB's.
pub(super) fn save_side(
    side: &Side,
    magic: &[u8; 8],
    key: PdbKey,
    append: Option<PdbKey>,
    whole: &mut dyn FnMut(&mut Vec<u8>) -> bool,
    tail: &mut dyn FnMut(&mut Vec<u8>),
) -> std::io::Result<()> {
    if let Some(old) = append
        && side
            .read()
            .is_some_and(|d| d.get(..28) == Some(&side_header(magic, old)[..]))
    {
        let mut out = Vec::new();
        tail(&mut out);
        // (No PDB's while the tail is written.)
        side.write_at(0, &[0u8; 28])?;
        side.append(&out)?;
        return side.write_at(0, &side_header(magic, key));
    }
    let mut out = vec![0u8; 28];
    if !whole(&mut out) {
        side.remove();
        return Ok(());
    }
    out[..28].copy_from_slice(&side_header(magic, key));
    side.write(&out)
}

pub(super) struct Reader<'a> {
    pub data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub fn u32(&mut self) -> Option<u32> {
        let (v, rest) = self.data.split_first_chunk::<4>()?;
        self.data = rest;
        Some(u32::from_le_bytes(*v))
    }

    pub fn u64(&mut self) -> Option<u64> {
        let (v, rest) = self.data.split_first_chunk::<8>()?;
        self.data = rest;
        Some(u64::from_le_bytes(*v))
    }

    /// An identity (see [`crate::identity`]).
    pub fn identity<T: Identity>(&mut self) -> Option<T> {
        let (v, rest) = self.data.split_first_chunk::<16>()?;
        self.data = rest;
        Some(T::from_le_bytes(*v))
    }

    /// A count of records of at least `each` bytes, which what is left
    /// has room for (a damaged count isn't room to make).
    pub fn count(&mut self, each: usize) -> Option<usize> {
        let n = self.u32()? as usize;
        (n.checked_mul(each)? <= self.data.len()).then_some(n)
    }

    pub fn bytes(&mut self) -> Option<&'a [u8]> {
        let n = self.u32()? as usize;
        let v = self.data.get(..n)?;
        self.data = &self.data[n..];
        Some(v)
    }
}
