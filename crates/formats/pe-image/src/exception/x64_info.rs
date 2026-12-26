//! x64 `UNWIND_INFO`, read in place.

use turbonop_core::Rva;

use super::*;

/// `UWOP_*`: an x64 unwind code's operation (its slot's low four bits).
pub mod unwind_operation {
    pub const PUSH_NONVOL: u8 = 0;
    pub const ALLOC_LARGE: u8 = 1;
    pub const ALLOC_SMALL: u8 = 2;
    pub const SET_FPREG: u8 = 3;
    pub const SAVE_NONVOL: u8 = 4;
    pub const SAVE_NONVOL_FAR: u8 = 5;
    /// Version 2: an epilog (version 1's unused `UWOP_SAVE_XMM`).
    pub const EPILOG: u8 = 6;
    pub const SAVE_XMM128: u8 = 8;
    pub const SAVE_XMM128_FAR: u8 = 9;
    pub const PUSH_MACHFRAME: u8 = 10;
}

/// `UNW_FLAG_*`.
pub mod unwind_flags {
    pub const EHANDLER: u8 = 1;
    pub const UHANDLER: u8 = 2;
    pub const CHAININFO: u8 = 4;
}

/// x64 `UNWIND_INFO`.
#[derive(Clone, Copy, Debug)]
pub struct X64UnwindInfo<'data> {
    pub version: u8,
    pub flags: u8,
    pub prolog_size: u8,
    /// 0 if the function has no frame pointer.
    pub frame_register: u8,
    /// The frame pointer's offset from RSP, divided by 16.
    pub frame_offset: u8,
    /// The raw unwind codes (two bytes each).
    pub codes: &'data [u8],
    /// The RVA after the codes: the handler, or the chained entry.
    tail: Rva,
    file: ImageFile<'data>,
}

/// One decoded x64 unwind operation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X64UnwindCode {
    PushNonvol {
        reg: u8,
    },
    AllocLarge {
        size: u32,
    },
    AllocSmall {
        size: u32,
    },
    SetFpreg,
    SaveNonvol {
        reg: u8,
        offset: u32,
    },
    SaveNonvolFar {
        reg: u8,
        offset: u32,
    },
    /// Version 2: the first epilog code gives the size (and, in bit 0 of
    /// `flags`, whether the epilog is at the end of the function).
    EpilogFirst {
        flags: u8,
        size: u8,
    },
    /// Version 2: another epilog, at this distance from the function end.
    Epilog {
        offset_from_end: u32,
    },
    SaveXmm128 {
        reg: u8,
        offset: u32,
    },
    SaveXmm128Far {
        reg: u8,
        offset: u32,
    },
    PushMachframe {
        error_code: bool,
    },
    /// An operation this decoder does not know.
    Unknown {
        op: u8,
        info: u8,
    },
}

impl<'data> X64UnwindInfo<'data> {
    /// The number of code slots (two bytes each).
    pub fn count_of_codes(&self) -> usize {
        self.codes.len() / 2
    }

    /// The decoded codes: `(prolog offset, operation)`.
    pub fn unwind_codes(&self) -> impl Iterator<Item = (u8, X64UnwindCode)> + 'data {
        x64_unwind_codes(self.codes, self.version)
    }
}

/// Decodes raw x64 unwind codes (two bytes each, as in `UNWIND_INFO`):
/// `(prolog offset, operation)`. A code whose extra slots are missing ends
/// the sequence.
pub fn x64_unwind_codes(
    codes: &[u8],
    version: u8,
) -> impl Iterator<Item = (u8, X64UnwindCode)> + '_ {
    {
        let mut i = 0usize;
        let mut first_epilog = true;
        let slot = move |i: usize| -> Option<u32> {
            Some(u32::from(u16::from_le_bytes([
                *codes.get(i * 2)?,
                *codes.get(i * 2 + 1)?,
            ])))
        };
        core::iter::from_fn(move || {
            use unwind_operation::*;
            let offset = *codes.get(i * 2)?;
            let byte = *codes.get(i * 2 + 1)?;
            let (op, info) = (byte & 0xF, byte >> 4);
            i += 1;
            let code = match op {
                PUSH_NONVOL => X64UnwindCode::PushNonvol { reg: info },
                ALLOC_LARGE if info == 0 => {
                    let size = slot(i)? * 8;
                    i += 1;
                    X64UnwindCode::AllocLarge { size }
                }
                ALLOC_LARGE => {
                    let size = slot(i)? | slot(i + 1)? << 16;
                    i += 2;
                    X64UnwindCode::AllocLarge { size }
                }
                ALLOC_SMALL => X64UnwindCode::AllocSmall {
                    size: u32::from(info) * 8 + 8,
                },
                SET_FPREG => X64UnwindCode::SetFpreg,
                SAVE_NONVOL => {
                    let offset = slot(i)? * 8;
                    i += 1;
                    X64UnwindCode::SaveNonvol { reg: info, offset }
                }
                SAVE_NONVOL_FAR => {
                    let offset = slot(i)? | slot(i + 1)? << 16;
                    i += 2;
                    X64UnwindCode::SaveNonvolFar { reg: info, offset }
                }
                EPILOG if version >= 2 => {
                    if first_epilog {
                        first_epilog = false;
                        X64UnwindCode::EpilogFirst {
                            flags: info,
                            size: offset,
                        }
                    } else {
                        X64UnwindCode::Epilog {
                            offset_from_end: u32::from(offset) | u32::from(info) << 8,
                        }
                    }
                }
                SAVE_XMM128 => {
                    let offset = slot(i)? * 16;
                    i += 1;
                    X64UnwindCode::SaveXmm128 { reg: info, offset }
                }
                SAVE_XMM128_FAR => {
                    let offset = slot(i)? | slot(i + 1)? << 16;
                    i += 2;
                    X64UnwindCode::SaveXmm128Far { reg: info, offset }
                }
                PUSH_MACHFRAME => X64UnwindCode::PushMachframe {
                    error_code: info != 0,
                },
                _ => X64UnwindCode::Unknown { op, info },
            };
            Some((offset, code))
        })
    }
}

impl X64UnwindInfo<'_> {
    /// The record's size in bytes: the header, the codes (padded to an even
    /// count), and the handler RVA or the chained entry, but not the
    /// handler's own data (whose size depends on the handler).
    pub fn size(&self) -> u32 {
        // At most 255 codes (a byte counts them).
        let codes = u32::try_from(self.codes.len() / 2)
            .unwrap_or(u32::MAX)
            .div_ceil(2)
            * 4;
        let tail = if self.flags & unwind_flags::CHAININFO != 0 {
            12
        } else if self.flags & (unwind_flags::EHANDLER | unwind_flags::UHANDLER) != 0 {
            4
        } else {
            0
        };
        4 + codes + tail
    }

    /// The exception handler's RVA, if the flags call for one.
    pub fn handler(&self) -> Option<Rva> {
        if self.flags & (unwind_flags::EHANDLER | unwind_flags::UHANDLER) == 0
            || self.flags & unwind_flags::CHAININFO != 0
        {
            return None;
        }
        self.file.u32_at_rva(self.tail).map(Rva)
    }

    /// The RVA of the handler's language-specific data.
    pub fn handler_data(&self) -> Option<Rva> {
        self.handler()?;
        self.tail.get().checked_add(4).map(Rva)
    }

    /// The chained (parent) entry, for `CHAININFO`.
    pub fn chained(&self) -> Option<RuntimeFunction> {
        if self.flags & unwind_flags::CHAININFO == 0 {
            return None;
        }
        let b = self.file.bytes_at_rva(self.tail, 12).ok()?;
        let word = |at: usize| turbonop_core::u32_le_at(b, at).map(Rva);
        Some(RuntimeFunction::X64 {
            begin: word(0)?,
            end: word(4)?,
            unwind: word(8)?,
        })
    }
}

impl<'data> ImageFile<'data> {
    /// The x64 unwind information at `rva`.
    pub fn x64_unwind_info(&self, rva: Rva) -> Option<X64UnwindInfo<'data>> {
        let header = self.bytes_at_rva(rva, 4).ok()?;
        let count = u32::from(header[2]);
        // Codes are padded to an even count; then comes the handler or the
        // chained entry.
        let codes_len = count.div_ceil(2) * 4;
        let codes = if count == 0 {
            &[][..]
        } else {
            self.bytes_at_rva(Rva(rva.get().checked_add(4)?), count * 2)
                .ok()?
        };
        let tail = Rva(rva.get().checked_add(4 + codes_len)?);
        Some(X64UnwindInfo {
            version: header[0] & 7,
            flags: header[0] >> 3,
            prolog_size: header[1],
            frame_register: header[3] & 0xF,
            frame_offset: header[3] >> 4,
            codes,
            tail,
            file: *self,
        })
    }
}
