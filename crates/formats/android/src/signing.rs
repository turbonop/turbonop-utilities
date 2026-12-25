//! The APK signing block, between an APK's last entry and its central
//! directory: the signatures of the APK Signature Schemes v2 and v3, over
//! the whole file but the block itself, and what else tools leave there.
//!
//! (Scheme v1 is a JAR's signature, in `META-INF`; v4's is in a file
//! beside the APK.)

use std::ops::Range;

use turbonop_core::{Error, ErrorKind, Result};

use crate::chunk::{le32, le64, malformed, truncated};

/// What the block ends with.
const MAGIC: &[u8; 16] = b"APK Sig Block 42";

/// What a block's parts are.
pub mod id {
    /// The signers of scheme v2.
    pub const V2: u32 = 0x7109_871A;
    /// The signers of scheme v3.
    pub const V3: u32 = 0xF053_68C0;
    /// The signers of scheme v3.1: a newer key's, for newer systems.
    pub const V3_1: u32 = 0x1B93_AD61;
    /// Zeros that make the block a multiple of 4,096 bytes.
    pub const PADDING: u32 = 0x4272_6577;
}

/// What the part `id` holds, if that is known.
pub fn name(id: u32) -> Option<&'static str> {
    Some(match id {
        id::V2 => "APK Signature Scheme v2",
        id::V3 => "APK Signature Scheme v3",
        id::V3_1 => "APK Signature Scheme v3.1",
        id::PADDING => "padding",
        0x2B09_189E => "source stamp (v1)",
        0x6DFF_800D => "source stamp (v2)",
        0x504B_4453 => "dependencies' list, encrypted for Google Play",
        0x2146_444E => "Google Play's metadata",
        _ => return None,
    })
}

/// A part of the block.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Part<'d> {
    /// What it is: see [`id`] and [`name`].
    pub id: u32,
    /// Where its value is in the file.
    pub offset: u64,
    /// Its value.
    pub value: &'d [u8],
}

/// An APK signing block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SigningBlock<'d> {
    /// Where it is in the file, its sizes and its magic number too.
    pub range: Range<u64>,
    /// Its parts, in order.
    pub parts: Vec<Part<'d>>,
}

impl<'d> SigningBlock<'d> {
    /// The signing block of the APK `data`, whose central directory is at
    /// `central_directory`; none, if it has none.
    ///
    /// # Errors
    ///
    /// If it is damaged.
    pub fn find(data: &'d [u8], central_directory: u64) -> Result<Option<Self>> {
        let what = "APK signing block";
        let Some(range) = range(data, central_directory) else {
            return Ok(None);
        };
        let wrong = |at: usize| malformed(at, what);
        let (Ok(start), Ok(end)) = (usize::try_from(range.start), usize::try_from(range.end))
        else {
            return Ok(None);
        };
        let mut parts = Vec::new();
        let mut at = start + 8;
        let last = end - 24;
        while at < last {
            let size = usize::try_from(le64(data, at, what)?).map_err(|_| wrong(at))?;
            let from = at + 8;
            let to = from.checked_add(size).filter(|&to| size >= 4 && to <= last);
            let to = to.ok_or(wrong(at))?;
            parts.push(Part {
                id: le32(data, from, what)?,
                offset: from as u64 + 4,
                value: &data[from + 4..to],
            });
            at = to;
        }
        Ok(Some(Self { range, parts }))
    }

    /// The part `id`, if it has one.
    pub fn part(&self, id: u32) -> Option<&Part<'d>> {
        self.parts.iter().find(|p| p.id == id)
    }

    /// The signers of the scheme whose part is `id` ([`id::V2`],
    /// [`id::V3`], [`id::V3_1`]); none, if it isn't signed so.
    ///
    /// # Errors
    ///
    /// If they are damaged.
    pub fn signers(&self, id: u32) -> Result<Vec<Signer<'d>>> {
        let Some(part) = self.part(id) else {
            return Ok(Vec::new());
        };
        let at = usize::try_from(part.offset).unwrap_or(usize::MAX);
        let mut all = Reader::new(at, part.value).prefixed()?;
        let mut out = Vec::new();
        while !all.data.is_empty() {
            out.push(Signer::read(all.prefixed()?, id != id::V2)?);
        }
        Ok(out)
    }
}

/// Where the signing block before the central directory at
/// `central_directory` is, if there is one.
pub fn range(data: &[u8], central_directory: u64) -> Option<Range<u64>> {
    let end = usize::try_from(central_directory).ok()?;
    let magic = end.checked_sub(MAGIC.len())?;
    if data.get(magic..end)? != MAGIC {
        return None;
    }
    // (Its size, but for the field that says it first, is there twice.)
    let size = le64(data, magic.checked_sub(8)?, "").ok()?;
    let start = central_directory.checked_sub(size.checked_add(8)?)?;
    let first = le64(data, usize::try_from(start).ok()?, "").ok()?;
    (first == size && size >= 24).then_some(start..central_directory)
}

/// One who signed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signer<'d> {
    /// What is signed: the digests, certificates, and attributes, as they
    /// are in the file.
    pub signed: &'d [u8],
    /// Digests of the file's contents, each with its algorithm.
    pub digests: Vec<(u32, &'d [u8])>,
    /// The certificates (X.509, DER), the signer's own first.
    pub certificates: Vec<&'d [u8]>,
    /// The API levels it is for (scheme v3's).
    pub sdks: Option<(u32, u32)>,
    /// Other things signed: an id, and a value.
    pub attributes: Vec<(u32, &'d [u8])>,
    /// The signatures of `signed`, each with its algorithm.
    pub signatures: Vec<(u32, &'d [u8])>,
    /// The public key (its `SubjectPublicKeyInfo`, DER).
    pub public_key: &'d [u8],
}

/// Values with their lengths before them.
#[derive(Clone, Copy, Debug)]
struct Reader<'d> {
    at: usize,
    data: &'d [u8],
}

impl<'d> Reader<'d> {
    const WHAT: &'static str = "APK signature";

    fn new(at: usize, data: &'d [u8]) -> Self {
        Self { at, data }
    }

    fn u32(&mut self) -> Result<u32> {
        let v = le32(self.data, 0, Self::WHAT);
        let v = v.map_err(|_| truncated(self.at, Self::WHAT))?;
        self.data = &self.data[4..];
        self.at += 4;
        Ok(v)
    }

    fn prefixed(&mut self) -> Result<Self> {
        let size = self.u32()? as usize;
        if size > self.data.len() {
            return Err(truncated(self.at, Self::WHAT));
        }
        let (own, rest) = self.data.split_at(size);
        let out = Self::new(self.at, own);
        self.data = rest;
        self.at += size;
        Ok(out)
    }

    /// A list of numbered values, each a number and (`is_nested`: with a
    /// length of its own) bytes.
    fn numbered(&mut self, is_nested: bool) -> Result<Vec<(u32, &'d [u8])>> {
        let mut all = self.prefixed()?;
        let mut out = Vec::new();
        while !all.data.is_empty() {
            let mut one = all.prefixed()?;
            let id = one.u32()?;
            let value = if is_nested { one.prefixed()? } else { one };
            out.push((id, value.data));
        }
        Ok(out)
    }
}

impl<'d> Signer<'d> {
    fn read(mut r: Reader<'d>, has_sdks: bool) -> Result<Self> {
        let mut signed = r.prefixed()?;
        let whole = signed.data;
        let digests = signed.numbered(true)?;
        let mut list = signed.prefixed()?;
        let mut certificates = Vec::new();
        while !list.data.is_empty() {
            certificates.push(list.prefixed()?.data);
        }
        let mut sdks = None;
        if has_sdks {
            sdks = Some((signed.u32()?, signed.u32()?));
        }
        let attributes = signed.numbered(false)?;
        if has_sdks {
            // (Again outside what is signed: they must agree.)
            let again = (r.u32()?, r.u32()?);
            if sdks != Some(again) {
                return Err(Error::new(
                    ErrorKind::Malformed,
                    r.at as u64,
                    "APK signature's API levels",
                ));
            }
        }
        Ok(Self {
            signed: whole,
            digests,
            certificates,
            sdks,
            attributes,
            signatures: r.numbered(true)?,
            public_key: r.prefixed()?.data,
        })
    }
}

/// The attribute of a v3 signer that has the keys its own took the place of
/// ([`rotation`]).
pub const ROTATION: u32 = 0x3BA0_6F8C;

/// A key of those that signed an application, one after another.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RotatedKey<'d> {
    /// What the key before it signed: its certificate, and the algorithm.
    pub signed: &'d [u8],
    /// Its certificate (X.509, DER).
    pub certificate: &'d [u8],
    /// The algorithm of `signature` (0, of the first's).
    pub algorithm: u32,
    /// What the key may still be used for.
    pub flags: u32,
    /// The algorithm by which it signed the next (0, of the last's).
    pub next_algorithm: u32,
    /// The signature of `signed` by the key before it (none, of the
    /// first's).
    pub signature: &'d [u8],
}

/// The keys that an attribute [`ROTATION`]'s `value` has, the oldest first.
///
/// # Errors
///
/// If they are damaged.
pub fn rotation(value: &[u8]) -> Result<Vec<RotatedKey<'_>>> {
    let mut all = Reader::new(0, value);
    if all.u32()? != 1 {
        return Err(malformed(0, "APK signature's earlier keys"));
    }
    let mut out = Vec::new();
    while !all.data.is_empty() {
        let mut key = all.prefixed()?;
        let mut signed = key.prefixed()?;
        let whole = signed.data;
        out.push(RotatedKey {
            signed: whole,
            certificate: signed.prefixed()?.data,
            algorithm: signed.u32()?,
            flags: key.u32()?,
            next_algorithm: key.u32()?,
            signature: key.prefixed()?.data,
        });
    }
    Ok(out)
}

/// The name of a signature algorithm, if it is one of the schemes'.
pub fn algorithm_name(id: u32) -> Option<&'static str> {
    Some(match id {
        0x0101 => "RSASSA-PSS with SHA2-256",
        0x0102 => "RSASSA-PSS with SHA2-512",
        0x0103 => "RSASSA-PKCS1-v1_5 with SHA2-256",
        0x0104 => "RSASSA-PKCS1-v1_5 with SHA2-512",
        0x0201 => "ECDSA with SHA2-256",
        0x0202 => "ECDSA with SHA2-512",
        0x0301 => "DSA with SHA2-256",
        0x0421 => "RSASSA-PKCS1-v1_5 with SHA2-256, of a hash tree",
        0x0423 => "ECDSA with SHA2-256, of a hash tree",
        0x0425 => "DSA with SHA2-256, of a hash tree",
        _ => return None,
    })
}
