//! COMDAT checksums.

/// A section definition's `CheckSum` of `data`: the CRC-32 register
/// updated from 0, with no final inversion.
pub fn checksum(data: &[u8]) -> u32 {
    turbonop_core::crc32::update(0, data)
}
