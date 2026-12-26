//! ARM64 unwind codes: what each says, and its bytes.

use alloc::vec::Vec;

use super::UnwindDataError;

/// One ARM64 unwind code. Offsets and sizes are in bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Arm64UnwindCode {
    /// `sub sp, sp, #size` (size < 512).
    AllocS {
        size: u32,
    },
    /// `stp x19, x20, [sp, #-offset]!`.
    SaveR19R20X {
        offset: u32,
    },
    /// `stp fp, lr, [sp, #offset]`.
    SaveFpLr {
        offset: u32,
    },
    /// `stp fp, lr, [sp, #-offset]!`.
    SaveFpLrX {
        offset: u32,
    },
    /// `sub sp, sp, #size` (size < 32 KB).
    AllocM {
        size: u32,
    },
    /// `stp x(19+reg), x(20+reg), [sp, #offset]`.
    SaveRegp {
        reg: u8,
        offset: u32,
    },
    /// `stp x(19+reg), x(20+reg), [sp, #-offset]!`.
    SaveRegpX {
        reg: u8,
        offset: u32,
    },
    /// `str x(19+reg), [sp, #offset]`.
    SaveReg {
        reg: u8,
        offset: u32,
    },
    /// `str x(19+reg), [sp, #-offset]!`.
    SaveRegX {
        reg: u8,
        offset: u32,
    },
    /// `stp x(19+2*reg), lr, [sp, #offset]`.
    SaveLrpair {
        reg: u8,
        offset: u32,
    },
    /// `stp d(8+reg), d(9+reg), [sp, #offset]`.
    SaveFregp {
        reg: u8,
        offset: u32,
    },
    SaveFregpX {
        reg: u8,
        offset: u32,
    },
    SaveFreg {
        reg: u8,
        offset: u32,
    },
    SaveFregX {
        reg: u8,
        offset: u32,
    },
    /// Allocates `count` SVE vector lengths of stack.
    AllocZ {
        count: u8,
    },
    /// `sub sp, sp, #size` (size < 256 MB).
    AllocL {
        size: u32,
    },
    /// `mov fp, sp`.
    SetFp,
    /// `add fp, sp, #offset`.
    AddFp {
        offset: u32,
    },
    Nop,
    End,
    /// End of a code fragment whose prolog/epilog continues elsewhere.
    EndC,
    SaveNext,
    /// `stp`/`str` of any register, with an explicit kind (`save_any_reg`).
    SaveAnyReg {
        raw: u16,
    },
    /// `pacibsp`/`autibsp`.
    PacSignLr,
    /// Custom stack cases: 0xE8 `MSFT_OP_TRAP_FRAME`, 0xE9
    /// `MSFT_OP_MACHINE_FRAME`, 0xEA `MSFT_OP_CONTEXT`, 0xEB
    /// `MSFT_OP_EC_CONTEXT`, 0xEC `MSFT_OP_CLEAR_UNWOUND_TO_CALL`.
    Custom {
        op: u8,
    },
    /// A reserved code. (0xF8 to 0xFB have one to four bytes after them,
    /// which this leaves out.)
    Reserved {
        op: u8,
    },
}

impl Arm64UnwindCode {
    /// Decodes the code at the start of `b`: the code and its length.
    pub fn decode(b: &[u8]) -> Option<(Self, usize)> {
        let b0 = *b.first()?;
        let b1 = || b.get(1).copied().map(u32::from);
        let w2 = || Some(u32::from(b0) << 8 | b1()?);
        Some(match b0 {
            0x00..=0x1F => (
                Self::AllocS {
                    size: u32::from(b0) * 16,
                },
                1,
            ),
            0x20..=0x3F => (
                Self::SaveR19R20X {
                    offset: u32::from(b0 & 0x1F) * 8,
                },
                1,
            ),
            0x40..=0x7F => (
                Self::SaveFpLr {
                    offset: u32::from(b0 & 0x3F) * 8,
                },
                1,
            ),
            0x80..=0xBF => (
                Self::SaveFpLrX {
                    offset: (u32::from(b0 & 0x3F) + 1) * 8,
                },
                1,
            ),
            0xC0..=0xC7 => (
                Self::AllocM {
                    size: (w2()? & 0x7FF) * 16,
                },
                2,
            ),
            0xC8..=0xCF => {
                let w = w2()?;
                let reg = ((w >> 6) & 0xF) as u8;
                let off = w & 0x3F;
                match b0 & 0xFC {
                    0xC8 => (
                        Self::SaveRegp {
                            reg,
                            offset: off * 8,
                        },
                        2,
                    ),
                    _ => (
                        Self::SaveRegpX {
                            reg,
                            offset: (off + 1) * 8,
                        },
                        2,
                    ),
                }
            }
            0xD0..=0xD5 => {
                let w = w2()?;
                let reg = ((w >> 6) & 0xF) as u8;
                let off = w & 0x3F;
                match b0 & 0xFC {
                    0xD0 => (
                        Self::SaveReg {
                            reg,
                            offset: off * 8,
                        },
                        2,
                    ),
                    _ => {
                        // save_reg_x: 1101010x xxxzzzzz: reg is 4 bits,
                        // offset 5 bits.
                        let reg = ((w >> 5) & 0xF) as u8;
                        let off = w & 0x1F;
                        (
                            Self::SaveRegX {
                                reg,
                                offset: (off + 1) * 8,
                            },
                            2,
                        )
                    }
                }
            }
            0xD6..=0xD7 => {
                let w = w2()?;
                (
                    Self::SaveLrpair {
                        reg: ((w >> 6) & 7) as u8,
                        offset: (w & 0x3F) * 8,
                    },
                    2,
                )
            }
            0xD8..=0xDF => {
                let w = w2()?;
                let reg = ((w >> 6) & 7) as u8;
                let off = w & 0x3F;
                match b0 & 0xFE {
                    0xD8 => (
                        Self::SaveFregp {
                            reg,
                            offset: off * 8,
                        },
                        2,
                    ),
                    0xDA => (
                        Self::SaveFregpX {
                            reg,
                            offset: (off + 1) * 8,
                        },
                        2,
                    ),
                    0xDC => (
                        Self::SaveFreg {
                            reg,
                            offset: off * 8,
                        },
                        2,
                    ),
                    _ if b0 == 0xDF => (
                        Self::AllocZ {
                            count: (w & 0xFF) as u8,
                        },
                        2,
                    ),
                    _ => {
                        // save_freg_x: 11011110 xxxzzzzz.
                        let reg = ((w >> 5) & 7) as u8;
                        let off = w & 0x1F;
                        (
                            Self::SaveFregX {
                                reg,
                                offset: (off + 1) * 8,
                            },
                            2,
                        )
                    }
                }
            }
            0xE0 => {
                let size = u32::from(*b.get(1)?) << 16
                    | u32::from(*b.get(2)?) << 8
                    | u32::from(*b.get(3)?);
                (Self::AllocL { size: size * 16 }, 4)
            }
            0xE1 => (Self::SetFp, 1),
            0xE2 => (Self::AddFp { offset: b1()? * 8 }, 2),
            0xE3 => (Self::Nop, 1),
            0xE4 => (Self::End, 1),
            0xE5 => (Self::EndC, 1),
            0xE6 => (Self::SaveNext, 1),
            0xE7 => {
                let raw = u16::from_le_bytes([*b.get(2)?, *b.get(1)?]);
                (Self::SaveAnyReg { raw }, 3)
            }
            0xE8..=0xEC => (Self::Custom { op: b0 }, 1),
            0xF8..=0xFB => (Self::Reserved { op: b0 }, usize::from(b0 - 0xF6)),
            0xFC => (Self::PacSignLr, 1),
            _ => (Self::Reserved { op: b0 }, 1),
        })
    }
}

impl Arm64UnwindCode {
    /// The code's length in bytes, as encoded.
    pub fn encoded_len(&self) -> usize {
        match *self {
            Self::AllocS { .. }
            | Self::SaveR19R20X { .. }
            | Self::SaveFpLr { .. }
            | Self::SaveFpLrX { .. }
            | Self::SetFp
            | Self::Nop
            | Self::End
            | Self::EndC
            | Self::SaveNext
            | Self::PacSignLr
            | Self::Custom { .. } => 1,
            Self::AllocM { .. }
            | Self::SaveRegp { .. }
            | Self::SaveRegpX { .. }
            | Self::SaveReg { .. }
            | Self::SaveRegX { .. }
            | Self::SaveLrpair { .. }
            | Self::SaveFregp { .. }
            | Self::SaveFregpX { .. }
            | Self::SaveFreg { .. }
            | Self::SaveFregX { .. }
            | Self::AllocZ { .. }
            | Self::AddFp { .. } => 2,
            Self::SaveAnyReg { .. } => 3,
            Self::AllocL { .. } => 4,
            Self::Reserved { op, .. } => match op {
                0xF8..=0xFB => usize::from(op - 0xF6),
                _ => 1,
            },
        }
    }

    /// Appends the code's bytes (most significant first, as `.xdata` holds
    /// them). The inverse of [`decode`](Self::decode); a value no code
    /// holds is out of range.
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<(), UnwindDataError> {
        // A scaled field: `value / unit`, below `limit`.
        fn scaled(
            value: u32,
            unit: u32,
            limit: u32,
            what: &'static str,
        ) -> Result<u32, UnwindDataError> {
            if value.is_multiple_of(unit) && value / unit < limit {
                Ok(value / unit)
            } else {
                Err(UnwindDataError::OutOfRange(what))
            }
        }
        // A writeback offset: `(z + 1) * 8`.
        fn writeback(value: u32, limit: u32, what: &'static str) -> Result<u32, UnwindDataError> {
            scaled(value, 8, limit + 1, what)?
                .checked_sub(1)
                .ok_or(UnwindDataError::OutOfRange(what))
        }
        fn register(reg: u8, limit: u8, what: &'static str) -> Result<u32, UnwindDataError> {
            if reg < limit {
                Ok(u32::from(reg))
            } else {
                Err(UnwindDataError::OutOfRange(what))
            }
        }
        #[allow(clippy::cast_possible_truncation)]
        let mut two = |word: u32| out.extend_from_slice(&[(word >> 8) as u8, word as u8]);
        #[allow(clippy::cast_possible_truncation)]
        match *self {
            Self::AllocS { size } => out.push(scaled(size, 16, 32, "alloc_s size")? as u8),
            Self::SaveR19R20X { offset } => {
                out.push(0x20 | scaled(offset, 8, 32, "save_r19r20_x offset")? as u8);
            }
            Self::SaveFpLr { offset } => {
                out.push(0x40 | scaled(offset, 8, 64, "save_fplr offset")? as u8);
            }
            Self::SaveFpLrX { offset } => {
                out.push(0x80 | writeback(offset, 64, "save_fplr_x offset")? as u8);
            }
            Self::AllocM { size } => two(0xC000 | scaled(size, 16, 0x800, "alloc_m size")?),
            Self::SaveRegp { reg, offset } => two(0xC800
                | register(reg, 16, "save_regp register")? << 6
                | scaled(offset, 8, 64, "save_regp offset")?),
            Self::SaveRegpX { reg, offset } => two(0xCC00
                | register(reg, 16, "save_regp_x register")? << 6
                | writeback(offset, 64, "save_regp_x offset")?),
            Self::SaveReg { reg, offset } => two(0xD000
                | register(reg, 16, "save_reg register")? << 6
                | scaled(offset, 8, 64, "save_reg offset")?),
            Self::SaveRegX { reg, offset } => two(0xD400
                | register(reg, 16, "save_reg_x register")? << 5
                | writeback(offset, 32, "save_reg_x offset")?),
            Self::SaveLrpair { reg, offset } => two(0xD600
                | register(reg, 8, "save_lrpair register")? << 6
                | scaled(offset, 8, 64, "save_lrpair offset")?),
            Self::SaveFregp { reg, offset } => two(0xD800
                | register(reg, 8, "save_fregp register")? << 6
                | scaled(offset, 8, 64, "save_fregp offset")?),
            Self::SaveFregpX { reg, offset } => two(0xDA00
                | register(reg, 8, "save_fregp_x register")? << 6
                | writeback(offset, 64, "save_fregp_x offset")?),
            Self::SaveFreg { reg, offset } => two(0xDC00
                | register(reg, 8, "save_freg register")? << 6
                | scaled(offset, 8, 64, "save_freg offset")?),
            Self::SaveFregX { reg, offset } => two(0xDE00
                | register(reg, 8, "save_freg_x register")? << 5
                | writeback(offset, 32, "save_freg_x offset")?),
            Self::AllocZ { count } => two(0xDF00 | u32::from(count)),
            Self::AllocL { size } => {
                let x = scaled(size, 16, 1 << 24, "alloc_l size")?;
                out.extend_from_slice(&[0xE0, (x >> 16) as u8, (x >> 8) as u8, x as u8]);
            }
            Self::SetFp => out.push(0xE1),
            Self::AddFp { offset } => two(0xE200 | scaled(offset, 8, 256, "add_fp offset")?),
            Self::Nop => out.push(0xE3),
            Self::End => out.push(0xE4),
            Self::EndC => out.push(0xE5),
            Self::SaveNext => out.push(0xE6),
            Self::SaveAnyReg { raw } => {
                let [high, low] = raw.to_be_bytes();
                out.extend_from_slice(&[0xE7, high, low]);
            }
            Self::Custom {
                op: op @ 0xE8..=0xEC,
            } => out.push(op),
            Self::Custom { .. } => return Err(UnwindDataError::OutOfRange("custom code")),
            Self::PacSignLr => out.push(0xFC),
            // (Those with bytes after them, which the code leaves out, aren't
            // encoded.)
            Self::Reserved {
                op: op @ (0xED..=0xF7 | 0xFD..=0xFF),
            } => out.push(op),
            Self::Reserved { .. } => return Err(UnwindDataError::OutOfRange("reserved code")),
        }
        Ok(())
    }
}
