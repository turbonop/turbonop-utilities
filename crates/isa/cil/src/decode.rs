//! Decoding: an instruction from bytes, and a method body's code
//! instruction by instruction.

use alloc::string::String;

use crate::opcode::{Opcode, OperandKind};

/// The most bytes an instruction's head has: its opcode (two bytes at
/// most) and its operand (eight at most); a `switch`'s targets follow its
/// head.
pub const MAX_HEAD: usize = 9;

/// A decoded instruction: its opcode, the bytes of its head (its opcode
/// and operand; a `switch`'s count, its targets after it), and its whole
/// length. Its operand is read from its bytes when asked.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct EncodedInstruction {
    head: [u8; MAX_HEAD],
    head_len: u8,
    opcode: Opcode,
    len: u32,
}

/// An instruction's operand.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Operand {
    /// None.
    None,
    /// An argument or local's number.
    Var(u16),
    /// An integer (`ShortI`, `I`, `I8`).
    Int(i64),
    /// A 32-bit float's bits.
    Float32(u32),
    /// A 64-bit float's bits.
    Float64(u64),
    /// A branch's offset, from the next instruction.
    Branch(i32),
    /// A switch's number of targets (they follow it: [`switch_targets`]).
    Switch(u32),
    /// A metadata token.
    Token(u32),
}

/// What stopped or interrupted decoding.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// No opcode has this value (decoding goes on after it).
    Unknown {
        /// Where.
        offset: u32,
        /// The value (one byte, or `0xFE00` and the second).
        value: u16,
    },
    /// The code ends in an instruction (decoding stops): an `0xFE` with no
    /// second byte (`opcode` `None`), or an operand cut short.
    Truncated {
        /// Where the instruction starts.
        offset: u32,
        /// The opcode, if its bytes are there.
        opcode: Option<Opcode>,
    },
}

impl core::fmt::Display for Error {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self {
            Error::Unknown { offset, value } => {
                write!(f, "unknown opcode {value:#x} at IL_{offset:04x}")
            }
            Error::Truncated {
                offset,
                opcode: Some(op),
            } => write!(f, "{} truncated at IL_{offset:04x}", op.mnemonic()),
            Error::Truncated {
                offset,
                opcode: None,
            } => write!(f, "instruction truncated at IL_{offset:04x}"),
        }
    }
}

impl core::error::Error for Error {}

/// Why the bytes at the start of some code aren't an instruction (see
/// [`decode`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeFailure {
    /// No opcode has this value.
    Unknown(u16),
    /// The bytes end before the instruction does: at least `needed` bytes
    /// are needed; the opcode, if its bytes are there.
    Truncated {
        /// How many bytes, at least.
        needed: usize,
        /// The opcode.
        opcode: Option<Opcode>,
    },
}

fn le(b: &[u8]) -> u64 {
    b.iter().rev().fold(0u64, |v, &x| (v << 8) | u64::from(x))
}

/// Decodes the instruction at the start of `bytes` (more may follow).
///
/// # Errors
///
/// [`DecodeFailure`]: no opcode has the value there, or the bytes end
/// before the instruction (a switch's targets included) does.
pub fn decode(bytes: &[u8]) -> Result<EncodedInstruction, DecodeFailure> {
    let Some(&first) = bytes.first() else {
        return Err(DecodeFailure::Truncated {
            needed: 1,
            opcode: None,
        });
    };
    let mut value = u16::from(first);
    if first == 0xFE {
        let Some(&b) = bytes.get(1) else {
            return Err(DecodeFailure::Truncated {
                needed: 2,
                opcode: None,
            });
        };
        value = 0xFE00 | u16::from(b);
    }
    let op = Opcode::from_value(value).ok_or(DecodeFailure::Unknown(value))?;
    let head_len = op.encoded_len() + op.operand().size();
    let truncated = |needed| DecodeFailure::Truncated {
        needed,
        opcode: Some(op),
    };
    let head = bytes.get(..head_len).ok_or(truncated(head_len))?;
    let mut len = head_len;
    if op.operand() == OperandKind::Switch {
        let count = le(&head[1..5]);
        let targets = usize::try_from(count)
            .ok()
            .and_then(|n| n.checked_mul(4))
            .and_then(|n| n.checked_add(head_len));
        len = match targets {
            Some(n) if n <= bytes.len() => n,
            Some(n) => return Err(truncated(n)),
            None => return Err(truncated(usize::MAX)),
        };
    }
    let mut i = EncodedInstruction {
        head: [0; MAX_HEAD],
        #[allow(clippy::cast_possible_truncation)]
        head_len: head_len as u8,
        opcode: op,
        len: u32::try_from(len).map_err(|_| truncated(usize::MAX))?,
    };
    i.head[..head_len].copy_from_slice(head);
    Ok(i)
}

impl EncodedInstruction {
    /// `opcode`'s instruction of these head bytes (its opcode's and
    /// operand's: at most [`MAX_HEAD`]) and whole length.
    pub(crate) fn from_head(opcode: Opcode, head: &[u8], len: u32) -> Self {
        let mut i = EncodedInstruction {
            head: [0; MAX_HEAD],
            head_len: 0,
            opcode,
            len,
        };
        let n = head.len().min(MAX_HEAD);
        i.head[..n].copy_from_slice(&head[..n]);
        #[allow(clippy::cast_possible_truncation)] // (At most `MAX_HEAD`.)
        {
            i.head_len = n as u8;
        }
        i
    }

    /// Its opcode.
    #[inline]
    pub fn opcode(&self) -> Opcode {
        self.opcode
    }

    /// Its head's bytes: its opcode and operand (a switch's count).
    #[inline]
    pub fn bytes(&self) -> &[u8] {
        &self.head[..usize::from(self.head_len)]
    }

    /// Its whole length in bytes (a switch's targets included).
    #[inline]
    pub fn len(&self) -> u32 {
        self.len
    }

    /// Whether it has no bytes (never: every instruction has an opcode).
    #[inline]
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Its operand.
    #[allow(clippy::cast_possible_truncation, clippy::cast_possible_wrap)]
    pub fn operand(&self) -> Operand {
        let op = self.opcode;
        let v = le(&self.bytes()[op.encoded_len()..]);
        match op.operand() {
            OperandKind::None => Operand::None,
            OperandKind::ShortVar | OperandKind::Var => Operand::Var(v as u16),
            OperandKind::ShortI => Operand::Int(i64::from(v as u8 as i8)),
            OperandKind::I => Operand::Int(i64::from(v as u32 as i32)),
            OperandKind::I8 => Operand::Int(v as i64),
            OperandKind::ShortR => Operand::Float32(v as u32),
            OperandKind::R => Operand::Float64(v),
            OperandKind::ShortBrTarget => Operand::Branch(i32::from(v as u8 as i8)),
            OperandKind::BrTarget => Operand::Branch(v as u32 as i32),
            OperandKind::Switch => Operand::Switch(v as u32),
            OperandKind::Method
            | OperandKind::Field
            | OperandKind::Type
            | OperandKind::Tok
            | OperandKind::String
            | OperandKind::Sig => Operand::Token(v as u32),
        }
    }

    /// A branch's target, as an offset in the code, the instruction being
    /// at `offset` (perhaps out of the code, or negative); `None` if it
    /// isn't a branch.
    pub fn branch_target(&self, offset: i64) -> Option<i64> {
        match self.operand() {
            Operand::Branch(d) => Some(
                offset
                    .wrapping_add(i64::from(self.len))
                    .wrapping_add(i64::from(d)),
            ),
            _ => None,
        }
    }
}

/// A switch's targets, as offsets in the code: `code` is the code from
/// the switch on, the switch being at `offset`. Nothing if `code` doesn't
/// start with a switch whose targets are there.
pub fn switch_targets(code: &[u8], offset: i64) -> impl Iterator<Item = i64> + '_ {
    let table = match decode(code) {
        Ok(i) if i.opcode.operand() == OperandKind::Switch => {
            let next = offset.wrapping_add(i64::from(i.len));
            Some((&code[5..i.len as usize], next))
        }
        _ => None,
    };
    let (bytes, next) = table.unwrap_or((&[], 0));
    bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(move |t| next.wrapping_add(i64::from(i32::from_le_bytes(*t))))
}

/// Decodes `code` instruction by instruction, each with its offset: an
/// unknown opcode gives an error and decoding goes on from the next byte;
/// a truncated instruction gives an error and ends it.
pub fn instructions(code: &[u8]) -> Instructions<'_> {
    Instructions {
        code,
        at: 0,
        done: false,
    }
}

/// The instructions of a method's code (see [`instructions`]).
#[derive(Clone, Debug)]
pub struct Instructions<'c> {
    code: &'c [u8],
    at: usize,
    done: bool,
}

impl Iterator for Instructions<'_> {
    type Item = Result<(u32, EncodedInstruction), Error>;

    #[allow(clippy::cast_possible_truncation)]
    fn next(&mut self) -> Option<Self::Item> {
        if self.done || self.at >= self.code.len() {
            return None;
        }
        let offset = self.at as u32;
        match decode(&self.code[self.at..]) {
            Ok(i) => {
                self.at += i.len as usize;
                Some(Ok((offset, i)))
            }
            Err(DecodeFailure::Unknown(value)) => {
                // (Its first byte, or both after `0xFE`.)
                self.at += if value >> 8 == 0xFE { 2 } else { 1 };
                Some(Err(Error::Unknown { offset, value }))
            }
            Err(DecodeFailure::Truncated { opcode, .. }) => {
                self.done = true;
                Some(Err(Error::Truncated { offset, opcode }))
            }
        }
    }
}

/// A branch target as `IL_xxxx` (System.Reflection.Metadata's offsets
/// are 32-bit: one out of range wraps).
#[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)]
pub fn label(target: i64) -> String {
    alloc::format!("IL_{:04x}", target as i32 as u32)
}

#[cfg(test)]
#[allow(clippy::cast_possible_truncation)]
mod tests {
    use alloc::vec;
    use alloc::vec::Vec;

    use super::*;

    #[test]
    fn decodes_operands() {
        let code = [
            0x00, // nop
            0x1F, 0xFB, // ldc.i4.s -5
            0x20, 0x78, 0x56, 0x34, 0x12, // ldc.i4
            0x21, 1, 0, 0, 0, 0, 0, 0, 0x80, // ldc.i8
            0x22, 0, 0, 0x20, 0x40, // ldc.r4 2.5
            0x2B, 0xFE, // br.s -2 (to itself)
            0x45, 2, 0, 0, 0, 1, 0, 0, 0, 0xF0, 0xFF, 0xFF, 0xFF, // switch
            0xFE, 0x0C, 0x03, 0x01, // ldloc 259
            0x28, 1, 0, 0, 0x0A, // call 0x0A000001
            0xFE, 0x12, 0x04, // unaligned. 4
        ];
        let ins: Vec<(u32, EncodedInstruction)> = instructions(&code).map(Result::unwrap).collect();
        let ops: Vec<(u32, &str, Operand)> = ins
            .iter()
            .map(|(at, i)| (*at, i.opcode().mnemonic(), i.operand()))
            .collect();
        assert_eq!(
            ops,
            [
                (0, "nop", Operand::None),
                (1, "ldc.i4.s", Operand::Int(-5)),
                (3, "ldc.i4", Operand::Int(0x1234_5678)),
                (8, "ldc.i8", Operand::Int(i64::MIN + 1)),
                (17, "ldc.r4", Operand::Float32(0x4020_0000)),
                (22, "br.s", Operand::Branch(-2)),
                (24, "switch", Operand::Switch(2)),
                (37, "ldloc", Operand::Var(259)),
                (41, "call", Operand::Token(0x0A00_0001)),
                (46, "unaligned.", Operand::Int(4)),
            ]
        );
        assert_eq!(ins[5].1.branch_target(22), Some(22));
        assert_eq!(ins[6].1.len(), 13);
        assert_eq!(ins[6].1.bytes(), [0x45, 2, 0, 0, 0]);
        assert_eq!(
            switch_targets(&code[24..], 24).collect::<Vec<_>>(),
            vec![38, 21]
        );
        assert_eq!(switch_targets(&code[0..], 0).count(), 0);
        assert_eq!(label(-1), "IL_ffffffff");
        assert_eq!(label(0x10), "IL_0010");
    }

    #[test]
    fn damage() {
        // An unknown opcode, then a good one.
        let r: Vec<_> = instructions(&[0x24, 0x2A]).collect();
        assert_eq!(
            r[0],
            Err(Error::Unknown {
                offset: 0,
                value: 0x24
            })
        );
        assert_eq!(r[1].unwrap().1.opcode().mnemonic(), "ret");
        // An unknown two-byte opcode: decoding goes on after both.
        let r: Vec<_> = instructions(&[0xFE, 0x08, 0x2A]).collect();
        assert_eq!(r.len(), 2, "{r:?}");
        // A lone 0xFE.
        let r: Vec<_> = instructions(&[0x00, 0xFE]).collect();
        assert_eq!(
            r[1],
            Err(Error::Truncated {
                offset: 1,
                opcode: None
            })
        );
        // Truncated operands, and a switch whose count overruns.
        for code in [
            &[0x20, 1, 2][..],
            &[0x45, 0xFF, 0xFF, 0xFF, 0xFF, 0],
            &[0x45, 1, 0, 0, 0],
        ] {
            let r: Vec<_> = instructions(code).collect();
            assert_eq!(r.len(), 1);
            assert!(matches!(
                r[0],
                Err(Error::Truncated {
                    offset: 0,
                    opcode: Some(_)
                })
            ));
        }
        assert_eq!(
            decode(&[0x45, 1, 0, 0, 0]),
            Err(DecodeFailure::Truncated {
                needed: 9,
                opcode: Opcode::from_value(0x45)
            })
        );
        // Every byte value: never a panic.
        for b in 0..=255u8 {
            for c in 0..=255u8 {
                let _ = instructions(&[b, c, 0, 0]).count();
                let _ = switch_targets(&[b, c, 0, 0], 0).count();
            }
        }
    }
}
