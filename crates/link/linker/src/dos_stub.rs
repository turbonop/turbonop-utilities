//! The image's beginning: its DOS header and stub.

use crate::config::Config;

/// The image's DOS header and stub: `/STUB`'s, or link.exe's own
/// ([`dos_header`]).
pub fn stub(c: &Config) -> std::borrow::Cow<'_, [u8]> {
    match &c.found.stub_image {
        Some(b) => std::borrow::Cow::Borrowed(b),
        None => std::borrow::Cow::Owned(dos_header().to_vec()),
    }
}

/// The size of the DOS header and stub link.exe writes.
pub const SIZE: usize = 0x80;

/// The DOS header and stub link.exe writes ("This program cannot be run
/// in DOS mode."), with e_lfanew zero (it is set once the Rich header's
/// size is known; the Rich header's checksum covers these bytes so).
pub fn dos_header() -> [u8; SIZE] {
    let mut d = [0u8; SIZE];
    let head: [u16; 14] = [0x5A4D, 0x90, 3, 0, 4, 0, 0xFFFF, 0, 0xB8, 0, 0, 0, 0x40, 0];
    for (i, v) in head.iter().enumerate() {
        d[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
    }
    const STUB: [u8; 64] = [
        0x0E, 0x1F, 0xBA, 0x0E, 0x00, 0xB4, 0x09, 0xCD, 0x21, 0xB8, 0x01, 0x4C, 0xCD, 0x21, 0x54,
        0x68, 0x69, 0x73, 0x20, 0x70, 0x72, 0x6F, 0x67, 0x72, 0x61, 0x6D, 0x20, 0x63, 0x61, 0x6E,
        0x6E, 0x6F, 0x74, 0x20, 0x62, 0x65, 0x20, 0x72, 0x75, 0x6E, 0x20, 0x69, 0x6E, 0x20, 0x44,
        0x4F, 0x53, 0x20, 0x6D, 0x6F, 0x64, 0x65, 0x2E, 0x0D, 0x0D, 0x0A, 0x24, 0x00, 0x00, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    d[0x40..].copy_from_slice(&STUB);
    d
}
