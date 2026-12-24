//! What the linker records about an image's code: the function starts
//! (`LC_FUNCTION_STARTS`) and the code signature (`LC_CODE_SIGNATURE`: its
//! superblob's blobs, and its code directory). (The compact unwind
//! information is [`unwind_info`](crate::unwind_info)'s.)
//!
//! Bounded: at most 2^20 entries of each; damage ends a list.

use alloc::vec::Vec;

use turbonop_core::{leb128, u32_be_at, u64_be_at};

use turbonop_macho::LoadCommandType;

const MAX: usize = 1 << 20;

/// A blob of a code signature's superblob: its slot type
/// (`CSSLOT_*`), its magic, and where it lies in the signature.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SignatureBlob {
    pub slot: u32,
    pub magic: u32,
    pub offset: u32,
    pub length: u32,
}

/// A code directory (`CS_CodeDirectory`): what it signs, and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeDirectory<'d> {
    pub version: u32,
    pub flags: u32,
    pub identifier: &'d [u8],
    pub team: Option<&'d [u8]>,
    /// `CS_HASHTYPE_*` (2: SHA-256).
    pub hash_type: u8,
    pub hash_size: u8,
    /// Its pages' size (a power of two; 0: the whole file is one page).
    pub page_size: u64,
    pub special_slots: u32,
    pub code_slots: u32,
    /// The bytes of the file the code slots hash.
    pub code_limit: u64,
    /// The executable segment's file offset and size, and flags
    /// (version 0x20400 and later).
    pub exec_segment: Option<(u64, u64, u64)>,
}

/// A code directory's flags (`CS_*`): those read here.
pub mod code_flags {
    /// Signed without an identity.
    pub const ADHOC: u32 = 0x2;
    /// Its process loads only libraries of its own team, or Apple's.
    pub const REQUIRE_LV: u32 = 0x2000;
    /// The hardened runtime (which asks for library validation too,
    /// unless an entitlement turns it off).
    pub const RUNTIME: u32 = 0x1_0000;
    /// Signed by a linker, ad hoc.
    pub const LINKER_SIGNED: u32 = 0x2_0000;
}

/// A code signature: its blobs, and the first code directory's contents.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CodeSignature<'d> {
    pub blobs: Vec<SignatureBlob>,
    pub directory: Option<CodeDirectory<'d>>,
}

pub const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
pub const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
pub const CSMAGIC_REQUIREMENTS: u32 = 0xFADE_0C01;
pub const CSMAGIC_EMBEDDED_ENTITLEMENTS: u32 = 0xFADE_7171;
pub const CSMAGIC_BLOBWRAPPER: u32 = 0xFADE_0B01;
pub const CSSLOT_CODEDIRECTORY: u32 = 0;
pub const CSSLOT_REQUIREMENTS: u32 = 2;
pub const CSSLOT_ENTITLEMENTS: u32 = 5;
pub const CSSLOT_SIGNATURESLOT: u32 = 0x10000;
pub const CS_HASHTYPE_SHA1: u8 = 1;
pub const CS_HASHTYPE_SHA256: u8 = 2;

impl<'d> crate::ImageFile<'d> {
    fn linkedit(&self, cmd: LoadCommandType) -> Option<&'d [u8]> {
        let lc = self.load_commands().iter().find(|c| c.cmd == cmd)?;
        let (off, size) = self.linkedit_data(lc)?;
        self.data()
            .get(off as usize..(off as usize).checked_add(size as usize)?)
    }

    /// The functions' start addresses (`LC_FUNCTION_STARTS`), in order.
    pub fn function_starts(&self) -> Vec<u64> {
        let mut out = Vec::new();
        let Some(data) = self.linkedit(LoadCommandType::FUNCTION_STARTS) else {
            return out;
        };
        let mut addr = self.image_base();
        let mut at = 0usize;
        while at < data.len() && out.len() < MAX {
            // (At most eleven bytes.)
            let Ok(delta) = leb128::read_unsigned_bounded(data, &mut at, 11) else {
                return out;
            };
            if delta == 0 {
                break;
            }
            addr = addr.wrapping_add(delta);
            out.push(addr);
        }
        out
    }

    /// The entitlements in the code signature (a property list's XML), if
    /// there are any.
    pub fn entitlements(&self) -> Option<&'d [u8]> {
        let signature = self.linkedit(LoadCommandType::CODE_SIGNATURE)?;
        let blobs = self.code_signature()?.blobs;
        let blob = blobs
            .iter()
            .find(|b| b.magic == CSMAGIC_EMBEDDED_ENTITLEMENTS)?;
        let start = blob.offset as usize;
        let end = start.checked_add(blob.length as usize)?;
        // (After its magic and length.)
        signature.get(start.checked_add(8)?..end.min(signature.len()))
    }

    /// The code signature, if there is one.
    pub fn code_signature(&self) -> Option<CodeSignature<'d>> {
        let d = self.linkedit(LoadCommandType::CODE_SIGNATURE)?;
        if u32_be_at(d, 0)? != CSMAGIC_EMBEDDED_SIGNATURE {
            return None;
        }
        let count = u32_be_at(d, 8)? as usize;
        let mut sig = CodeSignature {
            blobs: Vec::new(),
            directory: None,
        };
        for i in 0..count.min(256) {
            let (Some(slot), Some(offset)) = (u32_be_at(d, 12 + i * 8), u32_be_at(d, 16 + i * 8))
            else {
                break;
            };
            let at = offset as usize;
            let (Some(magic), Some(length)) = (u32_be_at(d, at), u32_be_at(d, at + 4)) else {
                continue;
            };
            sig.blobs.push(SignatureBlob {
                slot,
                magic,
                offset,
                length,
            });
            if magic == CSMAGIC_CODEDIRECTORY && sig.directory.is_none() {
                sig.directory = code_directory(d.get(at..at.checked_add(length as usize)?)?);
            }
        }
        Some(sig)
    }
}

/// A code directory blob's contents.
fn code_directory(b: &[u8]) -> Option<CodeDirectory<'_>> {
    let string = |off: u32| -> Option<&[u8]> { b.get(off as usize..)?.split(|&c| c == 0).next() };
    let version = u32_be_at(b, 8)?;
    let page_log = *b.get(39)?;
    let mut cd = CodeDirectory {
        version,
        flags: u32_be_at(b, 12)?,
        identifier: string(u32_be_at(b, 20)?).unwrap_or(&[]),
        team: None,
        hash_type: *b.get(37)?,
        hash_size: *b.get(36)?,
        page_size: if page_log == 0 || page_log >= 64 {
            0
        } else {
            1u64 << page_log
        },
        special_slots: u32_be_at(b, 24)?,
        code_slots: u32_be_at(b, 28)?,
        code_limit: u64::from(u32_be_at(b, 32)?),
        exec_segment: None,
    };
    if version >= 0x20200 {
        cd.team = u32_be_at(b, 48).filter(|&o| o != 0).and_then(string);
    }
    if version >= 0x20300
        && let Some(limit) = u64_be_at(b, 56).filter(|&l| l != 0)
    {
        cd.code_limit = limit;
    }
    if version >= 0x20400 {
        cd.exec_segment = Some((u64_be_at(b, 64)?, u64_be_at(b, 72)?, u64_be_at(b, 80)?));
    }
    Some(cd)
}
