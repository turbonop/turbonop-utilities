//! FPO records (`FPO_DATA`): how x86 functions without a frame pointer lay
//! out their frames, in an old image's debug directory
//! ([`debug_type::FPO`](crate::debug_type::FPO)) or a PDB's FPO stream.

use alloc::vec::Vec;

/// `FRAME_*`: an FPO record's kind of frame.
pub mod frame_type {
    /// No frame pointer: the frame is sized by the record.
    pub const FPO: u8 = 0;
    /// A trap frame.
    pub const TRAP: u8 = 1;
    /// A task state segment.
    pub const TSS: u8 = 2;
    /// A standard frame, with EBP as its frame pointer.
    pub const NONFPO: u8 = 3;
}

/// An old-style FPO record (`FPO_DATA`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fpo {
    /// The function's first byte (an RVA) and its size.
    pub start: u32,
    pub size: u32,
    /// Locals and parameters, in dwords.
    pub locals: u32,
    pub params: u16,
    /// The prolog's size in bytes, and how many registers it saves.
    pub prolog: u8,
    pub regs: u8,
    pub has_seh: bool,
    /// Whether the function sets up EBP as a frame pointer.
    pub uses_bp: bool,
    /// The kind of frame ([`frame_type`]).
    pub frame: u8,
}

impl Fpo {
    /// Every 16-byte record of an FPO stream.
    pub fn parse(stream: &[u8]) -> Vec<Fpo> {
        stream
            .as_chunks::<16>()
            .0
            .iter()
            .map(|r| {
                let w = |o: usize| u32::from_le_bytes([r[o], r[o + 1], r[o + 2], r[o + 3]]);
                let bits = u16::from_le_bytes([r[14], r[15]]);
                Fpo {
                    start: w(0),
                    size: w(4),
                    locals: w(8),
                    params: u16::from_le_bytes([r[12], r[13]]),
                    prolog: (bits & 0xFF) as u8,
                    regs: ((bits >> 8) & 7) as u8,
                    has_seh: bits & 0x800 != 0,
                    uses_bp: bits & 0x1000 != 0,
                    frame: (bits >> 14) as u8,
                }
            })
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_by_their_fields() {
        let mut stream = Vec::new();
        for w in [0x2000u32, 0x17, 2] {
            stream.extend(w.to_le_bytes());
        }
        stream.extend(1u16.to_le_bytes());
        // Prolog 5, 2 registers, SEH, EBP, frame 3.
        stream.extend((5u16 | 2 << 8 | 1 << 11 | 1 << 12 | 3 << 14).to_le_bytes());
        let record = Fpo {
            start: 0x2000,
            size: 0x17,
            locals: 2,
            params: 1,
            prolog: 5,
            regs: 2,
            has_seh: true,
            uses_bp: true,
            frame: 3,
        };
        assert_eq!(Fpo::parse(&stream), [record]);
        // (A partial record is ignored.)
        stream.extend([0; 15]);
        assert_eq!(Fpo::parse(&stream), [record]);
        assert_eq!(Fpo::parse(&stream[..15]), []);
    }
}
