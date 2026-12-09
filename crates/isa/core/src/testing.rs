//! Round-trip checks every [`Encode`] instruction set's tests run (the
//! `testing` feature).
//!
//! - [`exact`]: bytes → instruction → machine instruction → the same bytes.
//! - [`canonical`]: a machine instruction → instruction → the same machine instruction.
//! - [`moved`]: an instruction's machine instruction, encoded elsewhere, still means
//!   the same (its references are unchanged).
//! - [`fixups`]: with nothing resolved, its fixups say where each
//!   reference's bits are: patching their values in gives the resolved
//!   encoding.
//!
//! Each uses [`Numeric`] (addresses as numbers) unless it says otherwise.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use crate::{DecodeError, Encode, EncodeError, Fixup, Numeric, Resolver, Unresolved};

/// Why a round trip failed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Mismatch {
    /// The bytes didn't decode.
    Decode(DecodeError),
    /// The machine instruction didn't encode.
    Encode(EncodeError),
    /// The bytes differ.
    Bytes {
        /// The bytes expected.
        expected: Vec<u8>,
        /// The bytes encoded.
        actual: Vec<u8>,
    },
    /// The machine instructions differ (each as `Debug` shows it).
    MachineInstruction {
        /// The machine instruction expected.
        expected: String,
        /// The machine instruction decoded.
        actual: String,
    },
}

impl fmt::Display for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Mismatch::Decode(e) => write!(f, "decode: {e}"),
            Mismatch::Encode(e) => write!(f, "encode: {e}"),
            Mismatch::Bytes { expected, actual } => {
                write!(f, "bytes: expected {expected:02x?}, encoded {actual:02x?}")
            }
            Mismatch::MachineInstruction { expected, actual } => {
                write!(
                    f,
                    "machine instruction: expected {expected}, decoded {actual}"
                )
            }
        }
    }
}

/// How many bytes to encode into: room for any instruction's head, and
/// for one as long as `len` (a long one's: its [`lengths`](Encode::lengths)'
/// longest, or the bytes it was decoded from).
fn room<I: Encode>(len: usize) -> Vec<u8> {
    vec![0; len.max(I::MAX_LENGTH)]
}

/// An encoding's bytes, and its fixups.
type Encoding<F> = (Vec<u8>, Vec<Fixup<F>>);

/// `op` encoded at `place` by `resolver`: its bytes, and its fixups.
fn encode<I: Encode, R: Resolver + ?Sized>(
    isa: &I,
    cx: &I::Context,
    op: &I::MachineInstruction,
    place: u64,
    resolver: &R,
    room_for: usize,
) -> Result<Encoding<I::Field>, Mismatch> {
    let mut out = room::<I>(room_for.max(isa.lengths(cx, op).longest as usize));
    let mut fixups = Vec::new();
    let i = isa
        .encode(cx, op, place, resolver, &mut out, |f| fixups.push(f))
        .map_err(Mismatch::Encode)?;
    out.truncate(I::len(&i));
    Ok((out, fixups))
}

fn same_machine_instruction<I: Encode>(
    expected: &I::MachineInstruction,
    actual: &I::MachineInstruction,
) -> Result<(), Mismatch> {
    if expected == actual {
        Ok(())
    } else {
        Err(Mismatch::MachineInstruction {
            expected: format!("{expected:?}"),
            actual: format!("{actual:?}"),
        })
    }
}

/// The instruction at the start of `bytes`, at `place`, decodes, and its
/// machine instruction encodes back to its bytes, exactly.
///
/// # Errors
///
/// [`Mismatch`]: what differed.
pub fn exact<I: Encode>(
    isa: &I,
    cx: &I::Context,
    bytes: &[u8],
    place: u64,
) -> Result<(), Mismatch> {
    let i = isa.decode(cx, bytes, place).map_err(Mismatch::Decode)?;
    let len = I::len(&i);
    let op = isa.machine_instruction(cx, &i, place, &Numeric);
    let (actual, _) = encode(isa, cx, &op, place, &Numeric, len)?;
    let expected = bytes.get(..len).unwrap_or(bytes);
    if actual == expected {
        Ok(())
    } else {
        Err(Mismatch::Bytes {
            expected: expected.to_vec(),
            actual,
        })
    }
}

/// `op` encodes at `place`, and decodes back to `op` (built with its
/// encoding choices default, it is then canonical).
///
/// # Errors
///
/// [`Mismatch`]: what differed.
pub fn canonical<I: Encode>(
    isa: &I,
    cx: &I::Context,
    op: &I::MachineInstruction,
    place: u64,
) -> Result<(), Mismatch> {
    let (bytes, _) = encode(isa, cx, op, place, &Numeric, 0)?;
    let i = isa.decode(cx, &bytes, place).map_err(Mismatch::Decode)?;
    same_machine_instruction::<I>(op, &isa.machine_instruction(cx, &i, place, &Numeric))
}

/// The instruction at the start of `bytes`, at `from`, encoded at `to`,
/// decodes there to the same machine instruction: what it refers to is unchanged.
///
/// # Errors
///
/// [`Mismatch`]: what differed; [`Mismatch::Encode`] with
/// [`EncodeError::OutOfRange`] if a target is too far from `to`.
pub fn moved<I: Encode>(
    isa: &I,
    cx: &I::Context,
    bytes: &[u8],
    from: u64,
    to: u64,
) -> Result<(), Mismatch> {
    let i = isa.decode(cx, bytes, from).map_err(Mismatch::Decode)?;
    let op = isa.machine_instruction(cx, &i, from, &Numeric);
    let (moved, _) = encode(isa, cx, &op, to, &Numeric, I::len(&i))?;
    let j = isa.decode(cx, &moved, to).map_err(Mismatch::Decode)?;
    same_machine_instruction::<I>(&op, &isa.machine_instruction(cx, &j, to, &Numeric))
}

/// `op`, at `place`, encoded with nothing resolved, then each fixup
/// [`patch`](Encode::patch)ed with its value (as [`Numeric`] gives it),
/// gives the bytes encoded with [`Numeric`]: the fixups say where each
/// reference's bits are, and what they hold.
///
/// # Errors
///
/// [`Mismatch`]: what differed.
pub fn fixups<I: Encode>(
    isa: &I,
    cx: &I::Context,
    op: &I::MachineInstruction,
    place: u64,
) -> Result<(), Mismatch> {
    let (expected, _) = encode(isa, cx, op, place, &Numeric, 0)?;
    let (mut actual, fixups) = encode(isa, cx, op, place, &Unresolved, expected.len())?;
    for f in &fixups {
        if let Some(value) = Numeric.value(&f.reference) {
            isa.patch(f, place, value, &mut actual)
                .map_err(Mismatch::Encode)?;
        }
    }
    if actual == expected {
        Ok(())
    } else {
        Err(Mismatch::Bytes { expected, actual })
    }
}
