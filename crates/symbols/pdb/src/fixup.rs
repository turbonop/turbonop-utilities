//! The FIXUP stream: every relocation the linker applied to the image.
//!
//! `/DEBUGTYPE:CV,FIXUP` (not the default, and not implied by
//! `/DEBUG:FULL`) makes link.exe, and turbonop-link, write it: the DBI's
//! optional debug header names it ([`dbg_stream::FIXUP`]). Each record is
//! 12 bytes: the COFF relocation type, flags, the RVA of the relocated
//! field, and the RVA of the symbol the relocation named. The target is
//! the symbol's own address, without the addend: the field's bytes and
//! the type give the addend. It is what raising an image reads to know,
//! for certain, which bytes are addresses and of what
//! (docs/raising-images.md, tier A).
//!
//! [`dbg_stream::FIXUP`]: crate::dbi::dbg_stream::FIXUP

use turbonop_core::{Error, ErrorKind, Result};

/// The bits of [`Fixup::flags`], as turbonop-link writes them, following
/// link.exe's.
pub mod flags {
    /// The target is a function.
    pub const FUNCTION: u16 = 0x8000;
    /// The target is a `LABEL` symbol (`IMAGE_SYM_CLASS_LABEL`).
    pub const LABEL: u16 = 0x4000;
}

/// One relocation the linker applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Fixup {
    /// The COFF relocation type, of the image's machine.
    pub kind: u16,
    /// [`flags`].
    pub flags: u16,
    /// The RVA of the field the relocation wrote.
    pub site: u32,
    /// The RVA of the symbol it named, without the addend.
    pub target: u32,
}

impl Fixup {
    /// The size of a record.
    pub const SIZE: usize = 12;

    /// The record, as [`parse`] reads it.
    pub fn to_bytes(&self) -> [u8; Fixup::SIZE] {
        let mut bytes = [0; Fixup::SIZE];
        bytes[0..2].copy_from_slice(&self.kind.to_le_bytes());
        bytes[2..4].copy_from_slice(&self.flags.to_le_bytes());
        bytes[4..8].copy_from_slice(&self.site.to_le_bytes());
        bytes[8..12].copy_from_slice(&self.target.to_le_bytes());
        bytes
    }

    /// Whether the target is a function.
    #[inline]
    pub fn is_function(&self) -> bool {
        self.flags & flags::FUNCTION != 0
    }

    /// Whether the target is a `LABEL` symbol.
    #[inline]
    pub fn is_label(&self) -> bool {
        self.flags & flags::LABEL != 0
    }
}

/// The records of a FIXUP stream, in the stream's order. A stream whose
/// size isn't a whole number of records is malformed.
pub fn parse(data: &[u8]) -> Result<Vec<Fixup>> {
    let (records, rest) = data.as_chunks::<{ Fixup::SIZE }>();
    if !rest.is_empty() {
        return Err(Error::new(
            ErrorKind::Malformed,
            (data.len() - rest.len()) as u64,
            "FIXUP stream: a partial record",
        ));
    }
    Ok(records
        .iter()
        .map(|r| Fixup {
            kind: u16::from_le_bytes([r[0], r[1]]),
            flags: u16::from_le_bytes([r[2], r[3]]),
            site: u32::from_le_bytes([r[4], r[5], r[6], r[7]]),
            target: u32::from_le_bytes([r[8], r[9], r[10], r[11]]),
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_read_in_order() {
        let mut data = Vec::new();
        for (kind, flags, site, target) in [
            (4u16, 0x8000u16, 0x1010u32, 0x2000u32),
            (3, 0, 0x3000, 0x1000),
        ] {
            data.extend_from_slice(&kind.to_le_bytes());
            data.extend_from_slice(&flags.to_le_bytes());
            data.extend_from_slice(&site.to_le_bytes());
            data.extend_from_slice(&target.to_le_bytes());
        }
        let fixups = parse(&data).unwrap();
        assert_eq!(
            fixups,
            [
                Fixup {
                    kind: 4,
                    flags: 0x8000,
                    site: 0x1010,
                    target: 0x2000
                },
                Fixup {
                    kind: 3,
                    flags: 0,
                    site: 0x3000,
                    target: 0x1000
                },
            ]
        );
        assert_eq!(
            fixups.iter().flat_map(Fixup::to_bytes).collect::<Vec<u8>>(),
            data
        );
        assert!(fixups[0].is_function() && !fixups[0].is_label());
        assert!(parse(&data[..13]).is_err());
        assert!(parse(&[]).unwrap().is_empty());
    }
}
