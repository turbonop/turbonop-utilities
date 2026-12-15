//! Which kind of COFF file a file is, from its first bytes.

use core::mem::offset_of;

use crate::raw::{AnonymousHeader, BigObjHeader, FileHeader};

/// `{D1BAA1C7-BAEE-4BA9-AF20-FAF66AA4DCB8}`, the big-obj class ID
/// (`ANON_OBJECT_HEADER_BIGOBJ`), as stored.
pub const BIGOBJ_CLASS_ID: [u8; 16] = [
    0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B, 0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8,
];

/// The version a big-obj object's header has (`ANON_OBJECT_HEADER_BIGOBJ`'s
/// `Version`): the lowest that is one, and what the compiler writes.
pub const BIGOBJ_VERSION: u16 = 2;

/// `{0CB3FE38-D9A5-4DAB-AC9B-D6B6222653C2}`, the class ID of Visual C++'s
/// link-time code generation objects (`cl /GL`), as stored.
pub const LTCG_CLASS_ID: [u8; 16] = [
    0x38, 0xFE, 0xB3, 0x0C, 0xA5, 0xD9, 0xAB, 0x4D, 0xAC, 0x9B, 0xD6, 0xB6, 0x22, 0x26, 0x53, 0xC2,
];

/// An anonymous object header's `Sig1`: machine 0
/// (`IMAGE_FILE_MACHINE_UNKNOWN`), where a file header has its machine.
pub const ANONYMOUS_SIG1: u16 = 0;

/// An anonymous object header's `Sig2`, where a file header has its
/// section count.
pub const ANONYMOUS_SIG2: u16 = 0xFFFF;

/// The first four bytes of every anonymous object header (import objects,
/// big-obj and LTCG objects), as stored: [`ANONYMOUS_SIG1`] and
/// [`ANONYMOUS_SIG2`].
pub const ANONYMOUS_SIGNATURE: [u8; 4] = {
    let [sig1_low, sig1_high] = ANONYMOUS_SIG1.to_le_bytes();
    let [sig2_low, sig2_high] = ANONYMOUS_SIG2.to_le_bytes();
    [sig1_low, sig1_high, sig2_low, sig2_high]
};

/// An MZ stub's signature (`IMAGE_DOS_SIGNATURE`), its first two bytes.
pub const MZ_SIGNATURE: [u8; 2] = *b"MZ";

/// Where an MZ stub's DOS header holds the offset of the new header
/// (`e_lfanew`).
pub const NEW_HEADER_OFFSET_FIELD: usize = 0x3C;

/// A PE image's new header's signature (`IMAGE_NT_SIGNATURE`), before its
/// file header.
pub const PE_SIGNATURE: [u8; 4] = *b"PE\0\0";

/// What a file's first bytes say it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum FileKind {
    /// A PE image: an MZ stub whose new header is `PE\0\0`.
    Image,
    /// A regular COFF object (`IMAGE_FILE_HEADER`): anything else that
    /// doesn't start with an anonymous header's signature.
    Object,
    /// A big-obj object (`ANON_OBJECT_HEADER_BIGOBJ`: version 2 or later,
    /// with the big-obj class ID).
    BigObj,
    /// A short import object (`IMPORT_OBJECT_HEADER`: an anonymous header
    /// of version 0).
    Import,
    /// A `/GL` object (an anonymous header with the LTCG class ID): the
    /// compiler's intermediate language.
    Ltcg,
    /// Any other anonymous object.
    Anonymous,
}

/// What kind of COFF file `data` is, from its headers' signatures alone
/// (nothing else is read or checked), or `None` if it is too short to
/// have a header.
///
/// A regular object has no magic number: anything at least a file
/// header long that is none of the others is [`FileKind::Object`] (an
/// MZ file whose new header isn't `PE\0\0` too: an MS-DOS, NE, LE, or LX
/// executable).
pub fn file_kind(data: &[u8]) -> Option<FileKind> {
    if is_pe_image(data) {
        return Some(FileKind::Image);
    }
    let header = data.first_chunk::<{ size_of::<FileHeader>() }>()?;
    if !header.starts_with(&ANONYMOUS_SIGNATURE) {
        return Some(FileKind::Object);
    }
    const VERSION: usize = offset_of!(AnonymousHeader, version);
    let version = u16::from_le_bytes([header[VERSION], header[VERSION + 1]]);
    if version == 0 {
        return Some(FileKind::Import);
    }
    if data.len() < size_of::<AnonymousHeader>() {
        return Some(FileKind::Anonymous);
    }
    const CLASS_ID: usize = offset_of!(AnonymousHeader, class_id);
    let class = data.get(CLASS_ID..CLASS_ID + BIGOBJ_CLASS_ID.len());
    Some(
        if version >= BIGOBJ_VERSION
            && class == Some(&BIGOBJ_CLASS_ID[..])
            && data.len() >= size_of::<BigObjHeader>()
        {
            FileKind::BigObj
        } else if class == Some(&LTCG_CLASS_ID[..]) {
            FileKind::Ltcg
        } else {
            FileKind::Anonymous
        },
    )
}

/// Whether `data` starts with an MZ stub whose new header is `PE\0\0`.
fn is_pe_image(data: &[u8]) -> bool {
    data.starts_with(&MZ_SIGNATURE)
        && turbonop_core::u32_le_at(data, NEW_HEADER_OFFSET_FIELD)
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| data.get(at..at.checked_add(PE_SIGNATURE.len())?))
            == Some(&PE_SIGNATURE[..])
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anonymous(version: u16, class: &[u8; 16], len: usize) -> alloc::vec::Vec<u8> {
        let mut b = alloc::vec![0u8; len];
        b[2..4].copy_from_slice(&[0xFF, 0xFF]);
        b[4..6].copy_from_slice(&version.to_le_bytes());
        if len >= 28 {
            b[12..28].copy_from_slice(class);
        }
        b
    }

    #[test]
    fn kinds() {
        let mut object = alloc::vec![0u8; 20];
        object[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        assert_eq!(file_kind(&object), Some(FileKind::Object));
        assert_eq!(file_kind(&object[..19]), None);
        assert_eq!(
            file_kind(&anonymous(0, &[0; 16], 20)),
            Some(FileKind::Import)
        );
        assert_eq!(
            file_kind(&anonymous(2, &BIGOBJ_CLASS_ID, 56)),
            Some(FileKind::BigObj)
        );
        // Too short for a big-obj header, or too old.
        assert_eq!(
            file_kind(&anonymous(2, &BIGOBJ_CLASS_ID, 55)),
            Some(FileKind::Anonymous)
        );
        assert_eq!(
            file_kind(&anonymous(1, &BIGOBJ_CLASS_ID, 56)),
            Some(FileKind::Anonymous)
        );
        assert_eq!(
            file_kind(&anonymous(1, &LTCG_CLASS_ID, 32)),
            Some(FileKind::Ltcg)
        );
        assert_eq!(
            file_kind(&anonymous(1, &[0; 16], 31)),
            Some(FileKind::Anonymous)
        );
    }

    #[test]
    fn images() {
        let mut image = alloc::vec![0u8; 0x84];
        image[..2].copy_from_slice(b"MZ");
        image[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        image[0x80..0x84].copy_from_slice(b"PE\0\0");
        assert_eq!(file_kind(&image), Some(FileKind::Image));
        // Other MZ files have no more of a magic number than an object.
        assert_eq!(file_kind(&image[..0x82]), Some(FileKind::Object));
        image[0x80..0x84].copy_from_slice(b"NE\0\0");
        assert_eq!(file_kind(&image), Some(FileKind::Object));
        assert_eq!(file_kind(b"MZ"), None);
    }
}
