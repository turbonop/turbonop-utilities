//! x64 `UNWIND_INFO` as a value: decoded from its bytes, edited, and
//! encoded back.
//!
//! The layout is Microsoft's "x64 exception handling" documentation's:
//! a four-byte header (version and flags, the prolog's size, the count of
//! unwind code slots, the frame register and its offset), the codes (two
//! bytes a slot, padded to an even count), and then the handler's RVA and
//! its data, or the chained function's `RUNTIME_FUNCTION`. Version 2 lists
//! its epilogs in `UWOP_EPILOG` codes, ahead of the prolog's, as MSVC and
//! LLVM write them (LLVM's `MCWin64EH.cpp`, `EmitUnwindInfo`).

use alloc::vec::Vec;

use super::unwind_operation::{self as uwop, EPILOG};
use super::{UnwindDataError, UnwindHandler, UnwindReferences, unwind_flags};

/// x64 unwind information (`UNWIND_INFO`), versions 1 and 2.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X64Unwind {
    /// 1, or 2 (whose codes list its epilogs).
    pub version: u8,
    /// The prolog's length in bytes.
    pub prolog_size: u8,
    /// The frame pointer, if the function sets one.
    pub frame: Option<X64Frame>,
    /// Version 2: its epilogs (`UWOP_EPILOG`). None in version 1, and in a
    /// version 2 record that lists none.
    pub epilogs: Option<X64Epilogs>,
    /// The prolog's operations, as the codes list them: last first.
    pub operations: Vec<X64PrologOperation>,
    /// What is in the slot after the codes, if their count is odd, which
    /// nothing reads: 0, from most compilers. .NET's Native AOT compiler ends
    /// a record without a handler at its codes, and its runtime's own data
    /// for the function follows: that starts here.
    pub padding: u16,
    /// What follows the codes.
    pub tail: X64UnwindTail,
}

/// The frame pointer: its register and its offset from RSP when set.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X64Frame {
    /// The register's number, 1 to 15 (0 is no frame pointer: [`None`]).
    pub register: u8,
    /// In bytes: a multiple of 16, up to 240.
    pub offset: u32,
}

/// Version 2's epilogs. They share one size; each is given by its start's
/// distance back from the function's end, except that the last one may
/// instead be flagged as ending the function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct X64Epilogs {
    /// Each epilog's size in bytes, through the first byte of its last
    /// instruction (the unwinder's range check needs no more).
    pub size: u8,
    /// Whether the last epilog ends the function: it starts `size` bytes
    /// before the end, and needs no distance of its own (MSVC's `pgort`
    /// lists one again, now and then).
    pub last_at_end: bool,
    /// The other epilogs' starts, as distances back from the function's
    /// end (at most 4095), in the order the codes list them. A distance of
    /// 0 lists nothing: it pads the epilog codes to an even count.
    pub distances: Vec<u16>,
}

/// One prolog operation, and where in the prolog it ends.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct X64PrologOperation {
    /// The offset from the function's start of the end of the
    /// instruction that does it.
    pub code_offset: u8,
    pub operation: X64UnwindOperation,
}

/// A prolog operation (`UWOP_*`), each in the form its codes hold it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum X64UnwindOperation {
    /// `UWOP_PUSH_NONVOL`: `push` of a register.
    PushNonvolatile { register: u8 },
    /// `UWOP_ALLOC_SMALL`: `sub rsp`, 8 to 128 bytes.
    AllocateSmall { size: u32 },
    /// `UWOP_ALLOC_LARGE`: `sub rsp`; the size divided by 8 in one slot
    /// (up to 512K - 8), or `unscaled`, in two.
    AllocateLarge { size: u32, unscaled: bool },
    /// `UWOP_SET_FPREG`: the frame register set (see [`X64Frame`]). The
    /// code's info is unused; MSVC writes the frame's offset there (in
    /// bytes here: a multiple of 16, up to 240), LLVM 0.
    SetFramePointer { offset: u32 },
    /// `UWOP_SAVE_NONVOL` (`far`: `UWOP_SAVE_NONVOL_FAR`): `mov` of a
    /// register to the stack, at `offset` from the frame's base.
    SaveNonvolatile {
        register: u8,
        offset: u32,
        far: bool,
    },
    /// `UWOP_SAVE_XMM128` (`far`: `UWOP_SAVE_XMM128_FAR`): `movaps` of an
    /// XMM register to the stack.
    SaveXmm128 {
        register: u8,
        offset: u32,
        far: bool,
    },
    /// `UWOP_PUSH_MACHFRAME`: a machine frame (with an error code first).
    PushMachineFrame { error_code: bool },
}

/// The chained function's `RUNTIME_FUNCTION`, for `UNW_FLAG_CHAININFO`.
/// In an object, each field is the addend of the relocation at it (see
/// [`UnwindReferences::chained_function`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct X64ChainedFunction {
    pub begin: u32,
    pub end: u32,
    pub unwind: u32,
}

/// What follows the codes, as the flags say.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum X64UnwindTail {
    /// No flags: nothing.
    None,
    /// `UNW_FLAG_EHANDLER` (`exception`) and/or `UNW_FLAG_UHANDLER`
    /// (`termination`): the handler's RVA and its data.
    Handler {
        exception: bool,
        termination: bool,
        handler: UnwindHandler,
    },
    /// `UNW_FLAG_CHAININFO`: the function's unwinding continues with this
    /// one's.
    Chained(X64ChainedFunction),
}

impl X64Unwind {
    /// Chained unwind information, as a fragment split from `parent`'s
    /// function has: no prolog of its own, unwinding on as the parent's
    /// does.
    pub fn chained(parent: X64ChainedFunction) -> Self {
        X64Unwind {
            version: 1,
            prolog_size: 0,
            frame: None,
            epilogs: None,
            operations: Vec::new(),
            padding: 0,
            tail: X64UnwindTail::Chained(parent),
        }
    }

    /// The record's length at the start of `bytes`, without the handler's
    /// data: the header, the codes (padded to an even count), and the
    /// handler's RVA or the chained function. None if the bytes end first.
    pub fn size(bytes: &[u8]) -> Option<usize> {
        let header = bytes.get(..4)?;
        let codes = usize::from(header[2]).div_ceil(2) * 4;
        let flags = header[0] >> 3;
        let tail = if flags & unwind_flags::CHAININFO != 0 {
            12
        } else if flags & (unwind_flags::EHANDLER | unwind_flags::UHANDLER) != 0 {
            4
        } else {
            0
        };
        let size = 4 + codes + tail;
        (size <= bytes.len()).then_some(size)
    }

    /// Decodes the record at the start of `bytes`. A handler's data is
    /// every byte after its RVA: pass the bytes up to where the data ends.
    /// What this value doesn't represent (other versions, unknown flags or
    /// operations, operation info the operation doesn't use) is
    /// [`UnwindDataError::Unsupported`], so that a decoded value always
    /// encodes back to its bytes.
    pub fn decode(bytes: &[u8]) -> Result<Self, UnwindDataError> {
        let size = Self::size(bytes).ok_or(UnwindDataError::Truncated)?;
        let version = bytes[0] & 7;
        let flags = bytes[0] >> 3;
        if !matches!(version, 1 | 2) {
            return Err(UnwindDataError::Unsupported("version"));
        }
        let prolog_size = bytes[1];
        let count = usize::from(bytes[2]);
        let frame = match (bytes[3] & 0xF, bytes[3] >> 4) {
            (0, 0) => None,
            (0, _) => {
                return Err(UnwindDataError::Unsupported(
                    "frame offset without a register",
                ));
            }
            (register, offset) => Some(X64Frame {
                register,
                offset: u32::from(offset) * 16,
            }),
        };
        let slots = &bytes[4..4 + count * 2];
        let slot = |i: usize| -> Result<u32, UnwindDataError> {
            match slots.get(i * 2..i * 2 + 2) {
                Some(s) => Ok(u32::from(u16::from_le_bytes([s[0], s[1]]))),
                None => Err(UnwindDataError::Unsupported(
                    "an operation's slots past the count",
                )),
            }
        };
        let mut i = 0;
        // Version 2's epilog codes come first.
        let mut epilogs = None;
        if version == 2 && count > 0 && slots[1] & 0xF == EPILOG {
            let size = slots[0];
            let flags = slots[1] >> 4;
            if flags > 1 {
                return Err(UnwindDataError::Unsupported("epilog flags"));
            }
            i = 1;
            let mut distances = Vec::new();
            while i < count && slots[i * 2 + 1] & 0xF == EPILOG {
                distances.push(u16::from(slots[i * 2]) | u16::from(slots[i * 2 + 1] >> 4) << 8);
                i += 1;
            }
            epilogs = Some(X64Epilogs {
                size,
                last_at_end: flags == 1,
                distances,
            });
        }
        let mut operations = Vec::with_capacity(count - i);
        while i < count {
            let code_offset = slots[i * 2];
            let op = slots[i * 2 + 1] & 0xF;
            let info = slots[i * 2 + 1] >> 4;
            let wide =
                |at: usize| -> Result<u32, UnwindDataError> { Ok(slot(at)? | slot(at + 1)? << 16) };
            let (operation, used) = match (op, info) {
                (uwop::PUSH_NONVOL, register) => {
                    (X64UnwindOperation::PushNonvolatile { register }, 1)
                }
                (uwop::ALLOC_LARGE, 0) => (
                    X64UnwindOperation::AllocateLarge {
                        size: slot(i + 1)? * 8,
                        unscaled: false,
                    },
                    2,
                ),
                (uwop::ALLOC_LARGE, 1) => (
                    X64UnwindOperation::AllocateLarge {
                        size: wide(i + 1)?,
                        unscaled: true,
                    },
                    3,
                ),
                (uwop::ALLOC_SMALL, info) => (
                    X64UnwindOperation::AllocateSmall {
                        size: u32::from(info) * 8 + 8,
                    },
                    1,
                ),
                (uwop::SET_FPREG, info) => (
                    X64UnwindOperation::SetFramePointer {
                        offset: u32::from(info) * 16,
                    },
                    1,
                ),
                (uwop::SAVE_NONVOL, register) => (
                    X64UnwindOperation::SaveNonvolatile {
                        register,
                        offset: slot(i + 1)? * 8,
                        far: false,
                    },
                    2,
                ),
                (uwop::SAVE_NONVOL_FAR, register) => (
                    X64UnwindOperation::SaveNonvolatile {
                        register,
                        offset: wide(i + 1)?,
                        far: true,
                    },
                    3,
                ),
                (uwop::SAVE_XMM128, register) => (
                    X64UnwindOperation::SaveXmm128 {
                        register,
                        offset: slot(i + 1)? * 16,
                        far: false,
                    },
                    2,
                ),
                (uwop::SAVE_XMM128_FAR, register) => (
                    X64UnwindOperation::SaveXmm128 {
                        register,
                        offset: wide(i + 1)?,
                        far: true,
                    },
                    3,
                ),
                (uwop::PUSH_MACHFRAME, 0 | 1) => (
                    X64UnwindOperation::PushMachineFrame {
                        error_code: info == 1,
                    },
                    1,
                ),
                (uwop::ALLOC_LARGE | uwop::PUSH_MACHFRAME, _) => {
                    return Err(UnwindDataError::Unsupported("operation info"));
                }
                (EPILOG, _) if version == 2 => {
                    return Err(UnwindDataError::Unsupported(
                        "an epilog code after the prolog's",
                    ));
                }
                _ => return Err(UnwindDataError::Unsupported("operation")),
            };
            operations.push(X64PrologOperation {
                code_offset,
                operation,
            });
            i += used;
        }
        let padding = if count % 2 == 1 {
            u16::from_le_bytes([bytes[4 + count * 2], bytes[5 + count * 2]])
        } else {
            0
        };
        let tail_at = 4 + count.div_ceil(2) * 4;
        let word = |at: usize| {
            u32::from_le_bytes([bytes[at], bytes[at + 1], bytes[at + 2], bytes[at + 3]])
        };
        let tail = if flags
            & !(unwind_flags::EHANDLER | unwind_flags::UHANDLER | unwind_flags::CHAININFO)
            != 0
        {
            return Err(UnwindDataError::Unsupported("flags"));
        } else if flags & unwind_flags::CHAININFO != 0 {
            if flags != unwind_flags::CHAININFO {
                return Err(UnwindDataError::Unsupported("chained with handler flags"));
            }
            X64UnwindTail::Chained(X64ChainedFunction {
                begin: word(tail_at),
                end: word(tail_at + 4),
                unwind: word(tail_at + 8),
            })
        } else if flags != 0 {
            X64UnwindTail::Handler {
                exception: flags & unwind_flags::EHANDLER != 0,
                termination: flags & unwind_flags::UHANDLER != 0,
                handler: UnwindHandler {
                    routine: word(tail_at),
                    data: bytes[size..].to_vec(),
                },
            }
        } else {
            X64UnwindTail::None
        };
        Ok(X64Unwind {
            version,
            prolog_size,
            frame,
            epilogs,
            operations,
            padding,
            tail,
        })
    }

    /// The flags its tail calls for.
    pub fn flags(&self) -> u8 {
        match &self.tail {
            X64UnwindTail::None => 0,
            X64UnwindTail::Handler {
                exception,
                termination,
                ..
            } => {
                (if *exception {
                    unwind_flags::EHANDLER
                } else {
                    0
                }) | if *termination {
                    unwind_flags::UHANDLER
                } else {
                    0
                }
            }
            X64UnwindTail::Chained(_) => unwind_flags::CHAININFO,
        }
    }

    /// The number of code slots: the epilogs' and the operations'.
    fn slot_count(&self) -> usize {
        let epilogs = self.epilogs.as_ref().map_or(0, |e| 1 + e.distances.len());
        epilogs
            + self
                .operations
                .iter()
                .map(|o| o.operation.slots())
                .sum::<usize>()
    }

    /// The encoded length, handler data included.
    pub fn encoded_len(&self) -> usize {
        let tail = match &self.tail {
            X64UnwindTail::None => 0,
            X64UnwindTail::Handler { handler, .. } => 4 + handler.data.len(),
            X64UnwindTail::Chained(_) => 12,
        };
        4 + self.slot_count().div_ceil(2) * 4 + tail
    }

    /// Appends the record's bytes to `out`, and says where its references
    /// are (from the record's start).
    pub fn encode(&self, out: &mut Vec<u8>) -> Result<UnwindReferences, UnwindDataError> {
        if !matches!(self.version, 1 | 2) {
            return Err(UnwindDataError::OutOfRange("version"));
        }
        if self.version == 1 && self.epilogs.is_some() {
            return Err(UnwindDataError::OutOfRange("epilogs in version 1"));
        }
        if let X64UnwindTail::Handler {
            exception: false,
            termination: false,
            ..
        } = self.tail
        {
            return Err(UnwindDataError::OutOfRange(
                "a handler for neither exceptions nor termination",
            ));
        }
        let count = u8::try_from(self.slot_count())
            .map_err(|_| UnwindDataError::OutOfRange("count of codes"))?;
        let frame = match self.frame {
            None => 0,
            Some(X64Frame { register, offset }) => {
                if register == 0 || register > 15 || offset % 16 != 0 || offset > 240 {
                    return Err(UnwindDataError::OutOfRange("frame register"));
                }
                #[allow(clippy::cast_possible_truncation)]
                let offset = (offset / 16) as u8;
                register | offset << 4
            }
        };
        let start = out.len();
        out.reserve(self.encoded_len());
        out.extend_from_slice(&[
            self.version | self.flags() << 3,
            self.prolog_size,
            count,
            frame,
        ]);
        if let Some(epilogs) = &self.epilogs {
            out.extend_from_slice(&[epilogs.size, u8::from(epilogs.last_at_end) << 4 | EPILOG]);
            for &distance in &epilogs.distances {
                if distance > 0xFFF {
                    return Err(UnwindDataError::OutOfRange("epilog distance"));
                }
                #[allow(clippy::cast_possible_truncation)]
                out.extend_from_slice(&[distance as u8, ((distance >> 8) as u8) << 4 | EPILOG]);
            }
        }
        for operation in &self.operations {
            operation.encode(out)?;
        }
        if count % 2 == 1 {
            out.extend_from_slice(&self.padding.to_le_bytes());
        } else if self.padding != 0 {
            return Err(UnwindDataError::OutOfRange("padding of an even count"));
        }
        let tail = out.len() - start;
        let mut references = UnwindReferences::default();
        match &self.tail {
            X64UnwindTail::None => {}
            X64UnwindTail::Handler { handler, .. } => {
                references.handler = Some(tail);
                references.handler_data = Some(tail + 4);
                out.extend_from_slice(&handler.routine.to_le_bytes());
                out.extend_from_slice(&handler.data);
            }
            X64UnwindTail::Chained(function) => {
                references.chained_function = Some(tail);
                for word in [function.begin, function.end, function.unwind] {
                    out.extend_from_slice(&word.to_le_bytes());
                }
            }
        }
        Ok(references)
    }

    /// Version 2: gives the epilogs new starts (offsets from the function's
    /// start), keeping their size, for a function `function_length` bytes
    /// long. See [`X64Epilogs::new`].
    pub fn set_epilog_starts(
        &mut self,
        function_length: u32,
        starts: &[u32],
    ) -> Result<(), UnwindDataError> {
        let size = match &self.epilogs {
            Some(epilogs) => epilogs.size,
            None => {
                return Err(UnwindDataError::OutOfRange(
                    "epilogs listed by a record that has none",
                ));
            }
        };
        let epilogs = X64Epilogs::new(size, function_length, starts)?;
        let old = self.epilogs.as_ref().map_or(0, |e| e.distances.len());
        let count = self.slot_count() - old + epilogs.distances.len();
        if count > 255 {
            return Err(UnwindDataError::OutOfRange("count of codes"));
        }
        self.epilogs = Some(epilogs);
        Ok(())
    }
}

impl X64Epilogs {
    /// The epilogs that start at `starts` (offsets from the function's
    /// start), each `size` bytes, in a function `function_length` bytes
    /// long, listed as MSVC and LLVM list them: the last one first, flagged
    /// as ending the function if it does; the rest by distance from the
    /// end, nearest first; and a 0 to make the epilog codes an even count.
    pub fn new(size: u8, function_length: u32, starts: &[u32]) -> Result<Self, UnwindDataError> {
        let mut starts = starts.to_vec();
        starts.sort_unstable_by(|a, b| b.cmp(a));
        let last_at_end = starts
            .first()
            .is_some_and(|&last| last.checked_add(u32::from(size)) == Some(function_length));
        let mut distances = Vec::with_capacity(starts.len() + 1);
        for &start in &starts[usize::from(last_at_end)..] {
            let distance = function_length
                .checked_sub(start)
                .filter(|&d| d > 0 && d <= 0xFFF)
                .ok_or(UnwindDataError::OutOfRange("epilog distance"))?;
            #[allow(clippy::cast_possible_truncation)]
            distances.push(distance as u16);
        }
        if distances.len() % 2 == 0 {
            distances.push(0);
        }
        Ok(X64Epilogs {
            size,
            last_at_end,
            distances,
        })
    }

    /// The epilogs' starts, as offsets from the start of a function
    /// `function_length` bytes long: the last one's (if it ends the
    /// function), then the listed ones'.
    pub fn starts(&self, function_length: u32) -> Vec<u32> {
        let last = self
            .last_at_end
            .then(|| function_length.wrapping_sub(u32::from(self.size)));
        last.into_iter()
            .chain(
                self.distances
                    .iter()
                    .filter(|&&d| d != 0)
                    .map(|&d| function_length.wrapping_sub(u32::from(d))),
            )
            .collect()
    }
}

impl X64UnwindOperation {
    /// The code slots it takes.
    pub fn slots(&self) -> usize {
        match *self {
            Self::PushNonvolatile { .. }
            | Self::AllocateSmall { .. }
            | Self::SetFramePointer { .. }
            | Self::PushMachineFrame { .. } => 1,
            Self::AllocateLarge {
                unscaled: false, ..
            }
            | Self::SaveNonvolatile { far: false, .. }
            | Self::SaveXmm128 { far: false, .. } => 2,
            Self::AllocateLarge { unscaled: true, .. }
            | Self::SaveNonvolatile { far: true, .. }
            | Self::SaveXmm128 { far: true, .. } => 3,
        }
    }

    /// `sub rsp, size`, in the smallest form that holds it.
    pub fn allocate(size: u32) -> Self {
        if (8..=128).contains(&size) && size.is_multiple_of(8) {
            Self::AllocateSmall { size }
        } else {
            Self::AllocateLarge {
                size,
                unscaled: !size.is_multiple_of(8) || size / 8 > 0xFFFF,
            }
        }
    }
}

impl X64PrologOperation {
    fn encode(&self, out: &mut Vec<u8>) -> Result<(), UnwindDataError> {
        let register = |r: u8| {
            if r < 16 {
                Ok(r)
            } else {
                Err(UnwindDataError::OutOfRange("register"))
            }
        };
        let scaled = |value: u32, unit: u32, what| {
            if value.is_multiple_of(unit) && value / unit <= 0xFFFF {
                #[allow(clippy::cast_possible_truncation)]
                Ok((value / unit) as u16)
            } else {
                Err(UnwindDataError::OutOfRange(what))
            }
        };
        let (op, info, extra): (u8, u8, Slots) = match self.operation {
            X64UnwindOperation::PushNonvolatile { register: r } => {
                (uwop::PUSH_NONVOL, register(r)?, Slots::None)
            }
            X64UnwindOperation::AllocateSmall { size } => {
                if !(8..=128).contains(&size) || size % 8 != 0 {
                    return Err(UnwindDataError::OutOfRange("small allocation"));
                }
                #[allow(clippy::cast_possible_truncation)]
                (uwop::ALLOC_SMALL, (size / 8 - 1) as u8, Slots::None)
            }
            X64UnwindOperation::AllocateLarge {
                size,
                unscaled: false,
            } => (
                uwop::ALLOC_LARGE,
                0,
                Slots::One(scaled(size, 8, "large allocation")?),
            ),
            X64UnwindOperation::AllocateLarge {
                size,
                unscaled: true,
            } => (uwop::ALLOC_LARGE, 1, Slots::Two(size)),
            X64UnwindOperation::SetFramePointer { offset } => {
                if offset % 16 != 0 || offset > 240 {
                    return Err(UnwindDataError::OutOfRange("frame pointer offset"));
                }
                #[allow(clippy::cast_possible_truncation)]
                (uwop::SET_FPREG, (offset / 16) as u8, Slots::None)
            }
            X64UnwindOperation::SaveNonvolatile {
                register: r,
                offset,
                far: false,
            } => (
                uwop::SAVE_NONVOL,
                register(r)?,
                Slots::One(scaled(offset, 8, "save offset")?),
            ),
            X64UnwindOperation::SaveNonvolatile {
                register: r,
                offset,
                far: true,
            } => (uwop::SAVE_NONVOL_FAR, register(r)?, Slots::Two(offset)),
            X64UnwindOperation::SaveXmm128 {
                register: r,
                offset,
                far: false,
            } => (
                uwop::SAVE_XMM128,
                register(r)?,
                Slots::One(scaled(offset, 16, "XMM save offset")?),
            ),
            X64UnwindOperation::SaveXmm128 {
                register: r,
                offset,
                far: true,
            } => (uwop::SAVE_XMM128_FAR, register(r)?, Slots::Two(offset)),
            X64UnwindOperation::PushMachineFrame { error_code } => {
                (uwop::PUSH_MACHFRAME, u8::from(error_code), Slots::None)
            }
        };
        out.extend_from_slice(&[self.code_offset, info << 4 | op]);
        match extra {
            Slots::None => {}
            Slots::One(value) => out.extend_from_slice(&value.to_le_bytes()),
            // (Two slots, low half first: the value, little-endian.)
            Slots::Two(value) => out.extend_from_slice(&value.to_le_bytes()),
        }
        Ok(())
    }
}

/// The slots an operation has after its first.
enum Slots {
    None,
    One(u16),
    Two(u32),
}
