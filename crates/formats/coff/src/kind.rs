//! Which kind of COFF file a file is, from its first bytes.

/// `{D1BAA1C7-BAEE-4BA9-AF20-FAF66AA4DCB8}`, the big-obj class ID
/// (`ANON_OBJECT_HEADER_BIGOBJ`), as stored.
pub const BIGOBJ_CLASS_ID: [u8; 16] = [
    0xC7, 0xA1, 0xBA, 0xD1, 0xEE, 0xBA, 0xA9, 0x4B, 0xAF, 0x20, 0xFA, 0xF6, 0x6A, 0xA4, 0xDC, 0xB8,
];

/// `{0CB3FE38-D9A5-4DAB-AC9B-D6B6222653C2}`, the class ID of Visual C++'s
/// link-time code generation objects (`cl /GL`), as stored.
pub const LTCG_CLASS_ID: [u8; 16] = [
    0x38, 0xFE, 0xB3, 0x0C, 0xA5, 0xD9, 0xAB, 0x4D, 0xAC, 0x9B, 0xD6, 0xB6, 0x22, 0x26, 0x53, 0xC2,
];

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
    if data.len() < 20 {
        return None;
    }
    // Anonymous headers start with machine 0 (`Sig1`) and 0xFFFF in the
    // section count's place (`Sig2`).
    if data[..4] != [0, 0, 0xFF, 0xFF] {
        return Some(FileKind::Object);
    }
    let version = u16::from_le_bytes([data[4], data[5]]);
    if version == 0 {
        return Some(FileKind::Import);
    }
    if data.len() < 32 {
        return Some(FileKind::Anonymous);
    }
    let class = &data[12..28];
    Some(
        if version >= 2 && class == BIGOBJ_CLASS_ID && data.len() >= 56 {
            FileKind::BigObj
        } else if class == LTCG_CLASS_ID {
            FileKind::Ltcg
        } else {
            FileKind::Anonymous
        },
    )
}

/// Whether `data` starts with an MZ stub whose new header is `PE\0\0`.
fn is_pe_image(data: &[u8]) -> bool {
    data.starts_with(b"MZ")
        && turbonop_core::u32_le_at(data, 0x3C)
            .and_then(|at| usize::try_from(at).ok())
            .and_then(|at| data.get(at..at.checked_add(4)?))
            == Some(b"PE\0\0")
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
