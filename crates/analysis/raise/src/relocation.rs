//! Relocation maps: per format and machine, each relocation type ↔ where
//! its value goes (an instruction set's [`Field`](turbonop_isa::Encode::Field),
//! or a data width), its [`Relation`] and [`Part`], and how its addend sits
//! in the bytes. Read in both directions: raising looks a type up
//! ([`RelocationMap::mapping`]); lowering looks up a field, relation, and
//! part ([`RelocationMap::kind`]).
//!
//! The tables are checked in, one per machine: COFF's AMD64
//! ([`COFF_AMD64`]), ARM64 ([`COFF_ARM64`]), and I386 ([`COFF_I386`]). A
//! type with no mapping isn't guessed: raising fails and names it.

use turbonop_isa::{Part, Relation};
use turbonop_isa_any::AnyField;
use turbonop_isa_code::DataField;

use turbonop_arm64::Field as A64;
use turbonop_coff::relocation::{amd64, arm64, i386};
use turbonop_x86::Field as X86;

/// How a relocation's addend sits in the bytes it covers. (COFF's
/// relocations are REL: the addend is in the bytes.)
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Addend {
    /// A little-endian integer of this many bytes, signed.
    Little(u8),
    /// ARM64's B and BL: bits 25:0 of the word, in words.
    Branch26,
    /// ARM64's B.cond, CBZ, LDR (literal), ...: bits 23:5, in words.
    Branch19,
    /// ARM64's TBZ and TBNZ: bits 18:5, in words.
    Branch14,
    /// ARM64's ADR and ADRP: 21 bits (immhi, 23:5; immlo, 30:29), in
    /// bytes (ADRP's too, as the linkers read it).
    Adr21,
    /// ARM64's 12-bit immediate (bits 21:10) of an ADD or a load or
    /// store: in bytes, or (`scaled`) in units of the access's size, as
    /// the word says (a load or store's `size`, 16 bytes for a 128-bit
    /// SIMD one).
    Low12 {
        /// In units of the access's size.
        scaled: bool,
    },
}

impl Addend {
    /// How many bytes it covers.
    pub const fn width(self) -> u32 {
        match self {
            Addend::Little(w) => w as u32,
            _ => 4,
        }
    }

    /// The addend `bytes` (from the field's first byte) hold; `None` if
    /// they're too short.
    #[allow(clippy::cast_possible_wrap)] // Bits.
    pub fn read(self, bytes: &[u8]) -> Option<i64> {
        if let Addend::Little(width) = self {
            let w = usize::from(width);
            let field = bytes.get(..w).filter(|_| (1..=8).contains(&w))?;
            let mut le = [0u8; 8];
            le[..w].copy_from_slice(field);
            let bits = 8 * u32::from(width);
            return Some(sign_extend(u64::from_le_bytes(le), bits));
        }
        let word = word(bytes)?;
        Some(match self {
            Addend::Little(_) => return None,
            Addend::Branch26 => sign_extend(u64::from(word & 0x03FF_FFFF), 26) << 2,
            Addend::Branch19 => sign_extend(u64::from((word >> 5) & 0x7_FFFF), 19) << 2,
            Addend::Branch14 => sign_extend(u64::from((word >> 5) & 0x3FFF), 14) << 2,
            Addend::Adr21 => {
                let immhi = u64::from((word >> 5) & 0x7_FFFF);
                let immlo = u64::from((word >> 29) & 3);
                sign_extend((immhi << 2) | immlo, 21)
            }
            Addend::Low12 { scaled } => {
                let imm = i64::from((word >> 10) & 0xFFF);
                if scaled {
                    imm << access_size(word)
                } else {
                    imm
                }
            }
        })
    }

    /// Writes `addend` into `bytes` (from the field's first byte), the
    /// rest of the word as it is: whether it fits.
    #[allow(clippy::cast_possible_truncation, clippy::cast_sign_loss)] // Bits.
    pub fn write(self, bytes: &mut [u8], addend: i64) -> bool {
        if let Addend::Little(w) = self {
            let w = usize::from(w);
            if !(1..=8).contains(&w) || bytes.len() < w {
                return false;
            }
            if w < 8 {
                let bits = 8 * w as u32;
                let high = addend >> (bits - 1);
                if high != 0 && high != -1 && (addend as u64) >> bits != 0 {
                    return false;
                }
            }
            bytes[..w].copy_from_slice(&addend.to_le_bytes()[..w]);
            return true;
        }
        let Some(mut word) = word(bytes) else {
            return false;
        };
        let fits = |n: i64, width: u32| {
            let half = 1i64 << (width - 1);
            (-half..half).contains(&n)
        };
        let put = |word: &mut u32, low: u32, width: u32, n: i64| {
            let mask = ((1u64 << width) - 1) as u32;
            *word = (*word & !(mask << low)) | (((n as u32) & mask) << low);
        };
        match self {
            Addend::Little(_) => return false,
            Addend::Branch26 | Addend::Branch19 | Addend::Branch14 => {
                let (low, width) = match self {
                    Addend::Branch26 => (0, 26),
                    Addend::Branch19 => (5, 19),
                    _ => (5, 14),
                };
                if addend & 3 != 0 || !fits(addend >> 2, width) {
                    return false;
                }
                put(&mut word, low, width, addend >> 2);
            }
            Addend::Adr21 => {
                if !fits(addend, 21) {
                    return false;
                }
                put(&mut word, 29, 2, addend & 3);
                put(&mut word, 5, 19, addend >> 2);
            }
            Addend::Low12 { scaled } => {
                let shift = if scaled { access_size(word) } else { 0 };
                if addend < 0 || addend & ((1 << shift) - 1) != 0 || addend >> shift >= 4096 {
                    return false;
                }
                put(&mut word, 10, 12, addend >> shift);
            }
        }
        bytes[..4].copy_from_slice(&word.to_le_bytes());
        true
    }
}

/// The little-endian word at the start of `bytes`.
fn word(bytes: &[u8]) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?))
}

/// An ARM64 load or store's access size, as a power of two: `size` (bits
/// 31:30), plus 4 for a 128-bit SIMD access (`V`, bit 26, and `opc<1>`,
/// bit 23).
const fn access_size(word: u32) -> u32 {
    let size = word >> 30;
    if word & 0x0480_0000 == 0x0480_0000 {
        size + 4
    } else {
        size
    }
}

/// `value`'s low `bits` bits, sign-extended.
#[allow(clippy::cast_possible_wrap)] // Bits.
const fn sign_extend(value: u64, bits: u32) -> i64 {
    if bits >= 64 {
        return value as i64;
    }
    let shift = 64 - bits;
    ((value << shift) as i64) >> shift
}

/// One relocation type: the fields it fills (each a row of the map: the
/// first is how it's read in data), what of its referent it holds, and how
/// its addend sits in the bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Mapping {
    /// The type (`IMAGE_REL_<machine>_*`).
    pub kind: u16,
    /// The fields it fills: in an instruction (an instruction set's
    /// field), or in data (a width). The first is the one data has.
    pub fields: &'static [DataField<AnyField>],
    /// Which value of its referent.
    pub relation: Relation,
    /// Which bits of it.
    pub part: Part,
    /// How its addend sits in the bytes.
    pub addend: Addend,
    /// For a PC-relative type, how many bytes past the field's end its PC
    /// is (`REL32_1`..`REL32_5`'s 1 to 5); `None` for any other (ARM64's,
    /// from the instruction, are the instruction's own).
    pub after: Option<u8>,
}

impl Mapping {
    /// The field it has in data.
    pub fn data_field(&self) -> DataField<AnyField> {
        self.fields[0]
    }
}

/// How many bytes past `field`'s end the PC it's relative to is, if it's
/// one relative to its end (x86's branches and RIP-relative displacements,
/// a PC-relative datum).
pub fn pc_after(field: DataField<AnyField>) -> Option<u8> {
    match field {
        DataField::Relative(_)
        | DataField::Instruction(AnyField::X86(
            X86::Relative8 | X86::Relative16 | X86::Relative32,
        )) => Some(0),
        DataField::Instruction(AnyField::X86(X86::RipRelative { after })) => Some(after),
        _ => None,
    }
}

/// A format's relocation types for one machine.
#[derive(Debug)]
pub struct RelocationMap {
    /// The machine's name (for messages).
    pub name: &'static str,
    /// The types.
    pub mappings: &'static [Mapping],
    /// Each type's mapping (below 64), by type: an index, or `u8::MAX`.
    index: [u8; 64],
}

impl RelocationMap {
    // (Below 255 mappings, as the assertion says.)
    #[allow(clippy::cast_possible_truncation)]
    const fn new(name: &'static str, mappings: &'static [Mapping]) -> Self {
        let mut index = [u8::MAX; 64];
        let mut k = 0;
        while k < mappings.len() {
            let kind = mappings[k].kind as usize;
            assert!(kind < 64 && index[kind] == u8::MAX && k < u8::MAX as usize);
            index[kind] = k as u8;
            k += 1;
        }
        RelocationMap {
            name,
            mappings,
            index,
        }
    }

    /// Type `kind`'s mapping, if it has one.
    #[inline]
    pub fn mapping(&self, kind: u16) -> Option<&'static Mapping> {
        let k = *self.index.get(usize::from(kind))?;
        self.mappings.get(usize::from(k))
    }

    /// The type that fills `field` with a reference so related, of which
    /// `part` (the first, where two may).
    pub fn kind(
        &self,
        field: DataField<AnyField>,
        relation: Relation,
        part: Part,
    ) -> Option<&'static Mapping> {
        self.mappings
            .iter()
            .find(|m| m.relation == relation && m.part == part && m.fields.contains(&field))
    }
}

/// Shorthands for the tables.
const fn width(w: u8) -> DataField<AnyField> {
    DataField::Width(w)
}

const fn x86(f: X86) -> DataField<AnyField> {
    DataField::Instruction(AnyField::X86(f))
}

const fn a64(f: A64) -> DataField<AnyField> {
    DataField::Instruction(AnyField::Arm64(f))
}

const fn bits(shift: u8, width: u8) -> Part {
    Part::Bits {
        shift,
        width,
        adjusted: false,
        checked: false,
    }
}

const fn map(
    kind: u16,
    fields: &'static [DataField<AnyField>],
    relation: Relation,
    part: Part,
    addend: Addend,
) -> Mapping {
    Mapping {
        kind,
        fields,
        relation,
        part,
        addend,
        after: None,
    }
}

const fn relative(kind: u16, fields: &'static [DataField<AnyField>], after: u8, w: u8) -> Mapping {
    Mapping {
        kind,
        fields,
        relation: Relation::Address,
        part: Part::Whole,
        addend: Addend::Little(w),
        after: Some(after),
    }
}

use Relation::{Address, ImageRelative, Index, SectionIndex, SectionRelative};

/// 32-bit fields an absolute value fills, in x86 code.
const X86_ABSOLUTE_32: [DataField<AnyField>; 6] = [
    width(4),
    x86(X86::Immediate {
        size: 4,
        signed: true,
    }),
    x86(X86::Immediate {
        size: 4,
        signed: false,
    }),
    x86(X86::Displacement { size: 4 }),
    x86(X86::MemoryOffset { size: 4 }),
    x86(X86::FarOffset { size: 4 }),
];

/// 32-bit fields an RVA or a section offset fills, in x86 code.
const X86_OFFSET_32: [DataField<AnyField>; 4] = [
    width(4),
    x86(X86::Immediate {
        size: 4,
        signed: true,
    }),
    x86(X86::Immediate {
        size: 4,
        signed: false,
    }),
    x86(X86::Displacement { size: 4 }),
];

/// 16-bit fields a section's number fills, in x86 code.
const X86_SECTION: [DataField<AnyField>; 4] = [
    width(2),
    x86(X86::Immediate {
        size: 2,
        signed: true,
    }),
    x86(X86::Immediate {
        size: 2,
        signed: false,
    }),
    x86(X86::FarSegment),
];

/// COFF's AMD64 relocation types (`IMAGE_REL_AMD64_*`). Left out:
/// `ABSOLUTE` (nothing), `SREL32`, `PAIR`, and `SSPAN32` (no tool writes
/// them).
pub static COFF_AMD64: RelocationMap = RelocationMap::new(
    "AMD64",
    &[
        map(
            amd64::ADDR64,
            &[
                width(8),
                x86(X86::Immediate {
                    size: 8,
                    signed: false,
                }),
                x86(X86::Immediate {
                    size: 8,
                    signed: true,
                }),
                x86(X86::MemoryOffset { size: 8 }),
            ],
            Address,
            Part::Whole,
            Addend::Little(8),
        ),
        map(
            amd64::ADDR32,
            &X86_ABSOLUTE_32,
            Address,
            Part::Whole,
            Addend::Little(4),
        ),
        map(
            amd64::ADDR32NB,
            &X86_OFFSET_32,
            ImageRelative,
            Part::Whole,
            Addend::Little(4),
        ),
        relative(
            amd64::REL32,
            &[
                DataField::Relative(4),
                x86(X86::Relative32),
                x86(X86::RipRelative { after: 0 }),
            ],
            0,
            4,
        ),
        relative(
            amd64::REL32_1,
            &[DataField::Relative(4), x86(X86::RipRelative { after: 1 })],
            1,
            4,
        ),
        relative(
            amd64::REL32_2,
            &[DataField::Relative(4), x86(X86::RipRelative { after: 2 })],
            2,
            4,
        ),
        relative(
            amd64::REL32_3,
            &[DataField::Relative(4), x86(X86::RipRelative { after: 3 })],
            3,
            4,
        ),
        relative(
            amd64::REL32_4,
            &[DataField::Relative(4), x86(X86::RipRelative { after: 4 })],
            4,
            4,
        ),
        relative(
            amd64::REL32_5,
            &[DataField::Relative(4), x86(X86::RipRelative { after: 5 })],
            5,
            4,
        ),
        map(
            amd64::SECTION,
            &X86_SECTION,
            SectionIndex,
            Part::Whole,
            Addend::Little(2),
        ),
        map(
            amd64::SECREL,
            &X86_OFFSET_32,
            SectionRelative,
            Part::Whole,
            Addend::Little(4),
        ),
        map(
            amd64::SECREL7,
            &[width(1)],
            SectionRelative,
            bits(0, 7),
            Addend::Little(1),
        ),
        map(
            amd64::TOKEN,
            &[width(4)],
            Index,
            Part::Whole,
            Addend::Little(4),
        ),
    ],
);

/// COFF's I386 relocation types (`IMAGE_REL_I386_*`). Left out:
/// `ABSOLUTE` (nothing) and `SEG12` (no tool writes it).
pub static COFF_I386: RelocationMap = RelocationMap::new(
    "I386",
    &[
        map(
            i386::DIR16,
            &[
                width(2),
                x86(X86::Immediate {
                    size: 2,
                    signed: true,
                }),
                x86(X86::Immediate {
                    size: 2,
                    signed: false,
                }),
                x86(X86::Displacement { size: 2 }),
                x86(X86::MemoryOffset { size: 2 }),
                x86(X86::FarOffset { size: 2 }),
            ],
            Address,
            Part::Whole,
            Addend::Little(2),
        ),
        relative(
            i386::REL16,
            &[DataField::Relative(2), x86(X86::Relative16)],
            0,
            2,
        ),
        map(
            i386::DIR32,
            &X86_ABSOLUTE_32,
            Address,
            Part::Whole,
            Addend::Little(4),
        ),
        map(
            i386::DIR32NB,
            &X86_OFFSET_32,
            ImageRelative,
            Part::Whole,
            Addend::Little(4),
        ),
        map(
            i386::SECTION,
            &X86_SECTION,
            SectionIndex,
            Part::Whole,
            Addend::Little(2),
        ),
        map(
            i386::SECREL,
            &X86_OFFSET_32,
            SectionRelative,
            Part::Whole,
            Addend::Little(4),
        ),
        map(
            i386::TOKEN,
            &[width(4)],
            Index,
            Part::Whole,
            Addend::Little(4),
        ),
        map(
            i386::SECREL7,
            &[width(1)],
            SectionRelative,
            bits(0, 7),
            Addend::Little(1),
        ),
        relative(
            i386::REL32,
            &[DataField::Relative(4), x86(X86::Relative32)],
            0,
            4,
        ),
    ],
);

/// The fields of a load or store's scaled 12-bit offset, by access size.
const LOW12_SCALED: [DataField<AnyField>; 5] = [
    a64(A64::Low12 { scale: 0 }),
    a64(A64::Low12 { scale: 1 }),
    a64(A64::Low12 { scale: 2 }),
    a64(A64::Low12 { scale: 3 }),
    a64(A64::Low12 { scale: 4 }),
];

/// COFF's ARM64 relocation types (`IMAGE_REL_ARM64_*`). Left out:
/// `ABSOLUTE` (nothing).
pub static COFF_ARM64: RelocationMap = RelocationMap::new(
    "ARM64",
    &[
        map(
            arm64::ADDR32,
            &[width(4)],
            Address,
            Part::Whole,
            Addend::Little(4),
        ),
        map(
            arm64::ADDR32NB,
            &[width(4)],
            ImageRelative,
            Part::Whole,
            Addend::Little(4),
        ),
        map(
            arm64::BRANCH26,
            &[a64(A64::Branch26)],
            Address,
            Part::Whole,
            Addend::Branch26,
        ),
        map(
            arm64::PAGEBASE_REL21,
            &[a64(A64::Page21)],
            Address,
            Part::Page,
            Addend::Adr21,
        ),
        map(
            arm64::REL21,
            &[a64(A64::Adr21)],
            Address,
            Part::Whole,
            Addend::Adr21,
        ),
        map(
            arm64::PAGEOFFSET_12A,
            &[a64(A64::Low12 { scale: 0 })],
            Address,
            Part::PageOffset,
            Addend::Low12 { scaled: false },
        ),
        map(
            arm64::PAGEOFFSET_12L,
            &LOW12_SCALED,
            Address,
            Part::PageOffset,
            Addend::Low12 { scaled: true },
        ),
        map(
            arm64::SECREL,
            &[width(4)],
            SectionRelative,
            Part::Whole,
            Addend::Little(4),
        ),
        map(
            arm64::SECREL_LOW12A,
            &[a64(A64::Low12 { scale: 0 })],
            SectionRelative,
            bits(0, 12),
            Addend::Low12 { scaled: false },
        ),
        map(
            arm64::SECREL_HIGH12A,
            &[a64(A64::Low12 { scale: 0 })],
            SectionRelative,
            bits(12, 12),
            Addend::Low12 { scaled: false },
        ),
        map(
            arm64::SECREL_LOW12L,
            &LOW12_SCALED,
            SectionRelative,
            bits(0, 12),
            Addend::Low12 { scaled: true },
        ),
        map(
            arm64::TOKEN,
            &[width(4)],
            Index,
            Part::Whole,
            Addend::Little(4),
        ),
        map(
            arm64::SECTION,
            &[width(2)],
            SectionIndex,
            Part::Whole,
            Addend::Little(2),
        ),
        map(
            arm64::ADDR64,
            &[width(8)],
            Address,
            Part::Whole,
            Addend::Little(8),
        ),
        map(
            arm64::BRANCH19,
            &[a64(A64::Branch19)],
            Address,
            Part::Whole,
            Addend::Branch19,
        ),
        map(
            arm64::BRANCH14,
            &[a64(A64::Branch14)],
            Address,
            Part::Whole,
            Addend::Branch14,
        ),
        relative(arm64::REL32, &[DataField::Relative(4)], 0, 4),
    ],
);

/// The COFF relocation map for `machine`, if there is one.
pub fn coff(machine: turbonop_coff::Machine) -> Option<&'static RelocationMap> {
    use turbonop_coff::relocation::Types;
    match Types::of(machine)? {
        Types::Amd64 => Some(&COFF_AMD64),
        Types::I386 => Some(&COFF_I386),
        Types::Arm64 => Some(&COFF_ARM64),
        Types::Arm => None,
    }
}
