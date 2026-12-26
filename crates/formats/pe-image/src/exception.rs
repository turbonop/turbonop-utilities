//! The exception directory (`.pdata`) and unwind information (`.xdata`).
//!
//! x64 images have 12-byte `RUNTIME_FUNCTION` entries (begin, end, unwind
//! info RVA). ARM64 (and ARM32) images have 8-byte entries: a begin RVA and
//! either packed unwind data or the RVA of an `.xdata` record. ARM64EC
//! images mix the two in one table, with the code range map deciding which
//! kind each entry is.
//!
//! Besides reading unwind information in place, unwind information can be
//! raised to a value that can be edited and encoded back:
//! [`X64Unwind`] (x64 `UNWIND_INFO`, versions 1 and 2), [`Arm64Unwind`]
//! (ARM64 `.xdata`), and [`Arm64PackedUnwind`] (ARM64 packed unwind data).
//! A decoded value encodes to the bytes it was decoded from. The encoders
//! own no relocations: where the record holds an image-relative reference
//! (a handler, a chained function), [`UnwindReferences`] gives the field's
//! offset, for the caller to attach one.

use alloc::vec::Vec;
use turbonop_core::{Reader, Rva};

mod arm64_codes;
mod arm64_info;
mod arm64_unwind;
mod x64_info;
mod x64_unwind;

pub use arm64_codes::Arm64UnwindCode;
pub use arm64_info::{Arm64EpilogScope, Arm64PackedUnwind, Arm64Xdata, arm_xdata_extent};
pub use arm64_unwind::{Arm64Epilogs, Arm64Unwind};
pub use x64_info::{
    X64UnwindCode, X64UnwindInfo, unwind_flags, unwind_operation, x64_unwind_codes,
};
pub use x64_unwind::{
    X64ChainedFunction, X64Epilogs, X64Frame, X64PrologOperation, X64Unwind, X64UnwindOperation,
    X64UnwindTail,
};

use crate::ImageFile;
use turbonop_coff::Machine;

use crate::directory;
use crate::load_config::CodeKind;

/// One `.pdata` entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RuntimeFunction {
    /// x64: `[begin, end)` and the RVA of its `UNWIND_INFO`.
    X64 { begin: Rva, end: Rva, unwind: Rva },
    /// ARM64/ARM32: the function start and its unwind word, which is
    /// either packed unwind data (low two bits non-zero) or the RVA of an
    /// `.xdata` record.
    Arm { begin: Rva, unwind: u32 },
}

impl RuntimeFunction {
    /// The function's first byte.
    pub fn begin(&self) -> Rva {
        match *self {
            RuntimeFunction::X64 { begin, .. } | RuntimeFunction::Arm { begin, .. } => begin,
        }
    }

    /// For ARM entries: the packed-unwind flag (0 = `.xdata` RVA).
    pub fn arm_flag(&self) -> Option<u32> {
        match *self {
            RuntimeFunction::Arm { unwind, .. } => Some(unwind & 3),
            RuntimeFunction::X64 { .. } => None,
        }
    }
}

/// A `.pdata` entry and where it is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PdataEntry {
    /// The entry's offset from the start of the table (both tables, for
    /// hybrid images; see [`ImageFile::runtime_functions`]).
    pub offset: u32,
    /// The entry's own RVA.
    pub rva: Rva,
    /// Whether the entry is in the exception directory (rather than a
    /// hybrid image's second table).
    pub in_exception_directory: bool,
    pub function: RuntimeFunction,
}

impl<'data> ImageFile<'data> {
    /// The exception directory's raw bytes.
    pub fn pdata(&self) -> &'data [u8] {
        self.data_directory(directory::EXCEPTION)
            .and_then(|d| {
                self.bytes_at_rva(Rva(d.virtual_address.get()), d.size.get())
                    .ok()
            })
            .unwrap_or(&[])
    }

    /// The `.pdata` entries, in order. Hybrid images have a second table in
    /// their hybrid metadata. ARM64EC images (an x64 machine) list it, of
    /// ARM64 entries, first and then the exception directory; ARM64X images
    /// (an ARM64 machine) list the exception directory, of ARM64 entries,
    /// and then it, of x64 entries. Offsets run on across both.
    pub fn runtime_functions(&self) -> impl Iterator<Item = PdataEntry> + 'data {
        use crate::load_config::arm64ec;
        let hybrid = self
            .load_config()
            .and_then(|c| c.hybrid_metadata())
            .filter(|h| !h.is_x86());
        let (extra_rva, extra) = hybrid
            .as_ref()
            .and_then(|h| {
                let rva = h.field(arm64ec::EXTRA_RFE_TABLE);
                let size = h.field(arm64ec::EXTRA_RFE_TABLE_SIZE);
                (rva != 0).then(|| Some((rva, self.bytes_at_rva(Rva(rva), size).ok()?)))?
            })
            .unwrap_or((0, &[]));
        let pdata_rva = self
            .data_directory(directory::EXCEPTION)
            .map_or(0, |d| d.virtual_address.get());
        let fixed = match self.machine() {
            Machine::ARM64 | Machine::ARM64EC | Machine::ARM64X | Machine::ARMNT => Some(false),
            Machine::AMD64 if hybrid.is_none() => Some(true),
            Machine::AMD64 => None,
            _ => Some(true),
        };
        let is_x64 = move |begin: Rva| {
            fixed.unwrap_or_else(|| {
                hybrid
                    .as_ref()
                    .and_then(|h| h.code_kind_at(begin))
                    .is_some_and(|k| k == CodeKind::X64)
            })
        };
        let extra_len = u32::try_from(extra.len()).unwrap_or(u32::MAX);
        let arm64x = self.machine() == Machine::ARM64 && hybrid.is_some();
        let pdata = self.pdata();
        let pdata_len = u32::try_from(pdata.len()).unwrap_or(u32::MAX);
        // (data, its RVA, offset of its first entry, all x64 / all ARM / by
        // code map, whether it is the exception directory)
        let (first, second) = if arm64x {
            (
                (pdata, pdata_rva, 0, Some(false), true),
                (extra, extra_rva, pdata_len, Some(true), false),
            )
        } else {
            (
                (extra, extra_rva, 0, None, false),
                (pdata, pdata_rva, extra_len, None, true),
            )
        };
        let parse = move |(data, table_rva, base, kind, directory): (
            &'data [u8],
            u32,
            u32,
            Option<bool>,
            bool,
        )| {
            let mut r = Reader::new(data);
            core::iter::from_fn(move || {
                let position = u32::try_from(r.position()).ok()?;
                let offset = base.checked_add(position)?;
                let rva = Rva(table_rva.checked_add(position)?);
                let begin = Rva(r.u32_le().ok()?);
                let function = if kind.unwrap_or_else(|| is_x64(begin)) {
                    RuntimeFunction::X64 {
                        begin,
                        end: Rva(r.u32_le().ok()?),
                        unwind: Rva(r.u32_le().ok()?),
                    }
                } else {
                    RuntimeFunction::Arm {
                        begin,
                        unwind: r.u32_le().ok()?,
                    }
                };
                Some(PdataEntry {
                    offset,
                    rva,
                    in_exception_directory: directory,
                    function,
                })
            })
        };
        parse(first).chain(parse(second))
    }
}

/// Why unwind information can't be decoded to a value, or a value can't be
/// encoded.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum UnwindDataError {
    /// The bytes end inside the record.
    Truncated,
    /// The record holds something the value doesn't represent (this field
    /// or value), so it couldn't be encoded back as it was.
    Unsupported(&'static str),
    /// A value doesn't fit the field it's encoded in (this one).
    OutOfRange(&'static str),
}

impl core::fmt::Display for UnwindDataError {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            UnwindDataError::Truncated => f.write_str("the unwind information is truncated"),
            UnwindDataError::Unsupported(what) => {
                write!(f, "unsupported unwind information: {what}")
            }
            UnwindDataError::OutOfRange(what) => write!(f, "out of range: {what}"),
        }
    }
}

/// A language-specific handler named by unwind information, and its data.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct UnwindHandler {
    /// The handler's RVA (in an object, the addend of the relocation at
    /// its field: see [`UnwindReferences::handler`]).
    pub routine: u32,
    /// The handler's data, which follows the handler's RVA. Its length
    /// depends on the handler, so a decoder takes as data whatever bytes it
    /// is given after the RVA.
    pub data: Vec<u8>,
}

/// Where an encoded record's image-relative references are: offsets from
/// the record's start, for the caller to attach relocations to.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnwindReferences {
    /// The handler's RVA (four bytes).
    pub handler: Option<usize>,
    /// The handler's data.
    pub handler_data: Option<usize>,
    /// x64: the chained `RUNTIME_FUNCTION` (begin, end, and unwind RVAs,
    /// four bytes each).
    pub chained_function: Option<usize>,
}

#[cfg(test)]
mod tests {
    extern crate std;
    use std::vec;

    use super::*;
    use crate::testutil::image64_with;

    /// An image whose one section is the address space's last page, ending
    /// with `tail`.
    fn image_ending_with(tail: &[u8]) -> std::vec::Vec<u8> {
        let mut contents = vec![0u8; 0x1000];
        contents[0x1000 - tail.len()..].copy_from_slice(tail);
        image64_with(b".xdata", 0xFFFF_F000, &contents, &[])
    }

    /// x64 unwind information at the address space's top: what lies past
    /// it has no RVA, rather than one that wraps around.
    #[test]
    fn x64_unwind_information_at_the_top_of_the_address_space() {
        // One code slot, which would follow the header past the top.
        let data = image_ending_with(&[1, 0, 1, 0]);
        let file = ImageFile::parse(&data).unwrap();
        assert!(file.x64_unwind_info(Rva(0xFFFF_FFFC)).is_none());
        // A handler that is the last word: its data has no RVA.
        let data = image_ending_with(&[1 | unwind_flags::EHANDLER << 3, 0, 0, 0, 0x10, 0, 0, 0]);
        let file = ImageFile::parse(&data).unwrap();
        let info = file.x64_unwind_info(Rva(0xFFFF_FFF8)).unwrap();
        assert_eq!(info.handler(), Some(Rva(0x10)));
        assert_eq!(info.handler_data(), None);
    }

    /// An ARM64 `.xdata` record at the address space's top: its second
    /// header word has no RVA, rather than one that wraps around.
    #[test]
    fn arm64_xdata_at_the_top_of_the_address_space() {
        let data = image_ending_with(&[0; 4]);
        let file = ImageFile::parse(&data).unwrap();
        assert!(Arm64Xdata::parse(&file, Rva(0xFFFF_FFFC)).is_none());
        // A handler as the last word.
        let first: u32 = 1 << 20 | 1 << 27;
        let mut tail = first.to_le_bytes().to_vec();
        tail.extend_from_slice(&[0xE4, 0xE3, 0xE3, 0xE3]);
        tail.extend_from_slice(&0x20u32.to_le_bytes());
        let data = image_ending_with(&tail);
        let file = ImageFile::parse(&data).unwrap();
        let xdata = Arm64Xdata::parse(&file, Rva(0xFFFF_FFF4)).unwrap();
        assert_eq!((xdata.handler, xdata.size), (Some(Rva(0x20)), 12));
    }
}
