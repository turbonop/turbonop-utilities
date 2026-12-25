//! What each relocation type asks for, by format and machine: which value,
//! from where, in which bits.

pub(crate) mod coff;
pub(crate) mod elf;
mod elf_more;

use crate::field::{Field, Piece, Unit, bits};

/// The value a relocation is of (before its addend).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Of {
    /// Its symbol's address.
    Symbol,
    /// Its symbol's entry in the global offset table.
    Slot,
    /// The entry holding its symbol's address and the addend (MIPS's).
    SlotOfSum,
    /// The entry holding the 64 KiB page of its symbol's address and the
    /// addend (MIPS's, of a local symbol's).
    SlotOfPage,
    /// The global offset table's address.
    Table,
    /// The global pointer.
    Pointer,
    /// What the upper part at its symbol (an instruction's place) is the
    /// distance to: RISC-V's `%pcrel_lo`.
    UpperPart,
    /// Thread-local data's place in each thread's block: known to be of the
    /// symbol, and where that is only to a linker.
    Thread,
    /// Something of its symbol, but not its address or not read here.
    Unread,
    /// Nothing: a hint to the linker, or a number (a section's).
    Nothing,
}

/// What the value is less.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum From {
    /// Nothing: an address.
    Zero,
    /// The relocation's place.
    Place,
    /// The place's 4 KiB page, and the value then its own page.
    Page,
    /// The place's 8 bytes (MIPS's `ldpc`).
    PlaceOfEight,
    /// The global pointer.
    Pointer,
    /// The global offset table's address.
    Table,
    /// Its own 64 KiB page, rounded (MIPS's `%got_ofst`).
    OwnPage,
}

/// What is done with the value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Operation {
    /// It is put in its fields.
    Set,
    /// It is added to what they hold.
    Add,
    /// It is subtracted from that.
    Subtract,
}

/// What a relocation type asks for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Rule {
    pub(crate) of: Of,
    pub(crate) from: From,
    pub(crate) fields: &'static [Field],
    pub(crate) operation: Operation,
    /// Bytes past the place that the value is less too (x64's `REL32_4`:
    /// the end of the field, and of what follows it).
    pub(crate) past: u8,
}

impl Rule {
    pub(crate) const fn new(of: Of, from: From, fields: &'static [Field]) -> Rule {
        Rule {
            of,
            from,
            fields,
            operation: Operation::Set,
            past: 0,
        }
    }

    /// An address, in `fields`.
    pub(crate) const fn address(fields: &'static [Field]) -> Rule {
        Rule::new(Of::Symbol, From::Zero, fields)
    }

    /// A distance from the place, in `fields`.
    pub(crate) const fn relative(fields: &'static [Field]) -> Rule {
        Rule::new(Of::Symbol, From::Place, fields)
    }

    pub(crate) const fn less(mut self, past: u8) -> Rule {
        self.past = past;
        self
    }

    pub(crate) const fn doing(mut self, operation: Operation) -> Rule {
        self.operation = operation;
        self
    }

    pub(crate) const NOTHING: Rule = Rule::new(Of::Nothing, From::Zero, &[]);
    pub(crate) const THREAD: Rule = Rule::new(Of::Thread, From::Zero, &[]);
    pub(crate) const UNREAD: Rule = Rule::new(Of::Unread, From::Zero, &[]);
}

pub(crate) const BYTES_1: &[Field] = &[Field::bytes(1)];
pub(crate) const BYTES_2: &[Field] = &[Field::bytes(2)];
pub(crate) const BYTES_4: &[Field] = &[Field::bytes(4)];
pub(crate) const BYTES_8: &[Field] = &[Field::bytes(8)];

/// ARM64's fields, which its COFF, ELF, and Mach-O relocations share.
pub(crate) mod arm64 {
    use super::{Field, Piece, Unit, bits};

    /// `B`, `BL`.
    pub(crate) const BRANCH_26: &[Field] = &[Field::new(Unit::Little, &[bits(2, 26, 0)], 28)];
    /// `B.cond`, `CBZ`, `LDR` (literal).
    pub(crate) const BRANCH_19: &[Field] = &[Field::new(Unit::Little, &[bits(2, 19, 5)], 21)];
    /// `TBZ`.
    pub(crate) const BRANCH_14: &[Field] = &[Field::new(Unit::Little, &[bits(2, 14, 5)], 16)];
    /// `ADR`.
    pub(crate) const ADR: &[Field] = &[Field::new(
        Unit::Little,
        &[bits(0, 2, 29), bits(2, 19, 5)],
        21,
    )];
    /// `ADRP`, of pages.
    pub(crate) const ADRP: &[Field] = &[Field::new(
        Unit::Little,
        &[bits(12, 2, 29), bits(14, 19, 5)],
        33,
    )];
    const LOW: [&[Piece]; 5] = [
        &[bits(0, 12, 10)],
        &[bits(1, 11, 10)],
        &[bits(2, 10, 10)],
        &[bits(3, 9, 10)],
        &[bits(4, 8, 10)],
    ];
    const fn low(scale: usize) -> Field {
        Field::new(Unit::Little, LOW[scale], 0)
    }
    /// The low 12 bits, in units of 1, 2, 4, 8, and 16 bytes: `ADD`'s and
    /// each load's and store's.
    pub(crate) const LOW_12: [&[Field]; 5] = [
        &[const { low(0) }],
        &[const { low(1) }],
        &[const { low(2) }],
        &[const { low(3) }],
        &[const { low(4) }],
    ];
    /// `LDR`'s offset in the global offset table's page, of 15 bits.
    pub(crate) const LOW_15: &[Field] = &[Field::new(Unit::Little, &[bits(3, 12, 10)], 0)];
    /// `MOVZ`'s and `MOVK`'s, each of 16 bits.
    pub(crate) const MOVE: [&[Field]; 4] = [
        &[Field::new(Unit::Little, &[bits(0, 16, 5)], 0)],
        &[Field::new(Unit::Little, &[bits(16, 16, 5)], 0)],
        &[Field::new(Unit::Little, &[bits(32, 16, 5)], 0)],
        &[Field::new(Unit::Little, &[bits(48, 16, 5)], 0)],
    ];

    /// The low 12 bits' field of `instruction`: in units of what it loads or
    /// stores, or of bytes.
    pub(crate) fn low_12_of(instruction: u32) -> &'static [Field] {
        // (A load or a store with an unsigned offset.)
        if instruction & 0x3B00_0000 != 0x3900_0000 {
            return LOW_12[0];
        }
        let size = (instruction >> 30) as usize;
        // (128 bits: a vector's, its size 0 and the high bit of its `opc`.)
        let vector = instruction & 0x0480_0000 == 0x0480_0000;
        LOW_12[if vector && size == 0 { 4 } else { size }]
    }
}

/// 32-bit ARM's fields, which its COFF and ELF relocations share.
pub(crate) mod arm {
    use super::{Field, Unit, bits};

    /// A32's `B`, `BL`.
    pub(crate) const BRANCH_24: &[Field] = &[Field::new(Unit::Word, &[bits(2, 24, 0)], 26)];
    /// T32's `B`, `BL`.
    pub(crate) const THUMB_BRANCH_24: &[Field] = &[Field::new(
        Unit::ThumbBranch,
        &[
            bits(1, 11, 0),
            bits(12, 10, 16),
            bits(22, 1, 11),
            bits(23, 1, 13),
            bits(24, 1, 26),
        ],
        25,
    )];
    /// T32's conditional `B`.
    pub(crate) const THUMB_BRANCH_19: &[Field] = &[Field::new(
        Unit::Halves,
        &[
            bits(1, 11, 0),
            bits(12, 6, 16),
            bits(18, 1, 13),
            bits(19, 1, 11),
            bits(20, 1, 26),
        ],
        21,
    )];
    /// T32's 16-bit `B`, and a conditional one.
    pub(crate) const THUMB_BRANCH_11: &[Field] =
        &[Field::new(Unit::Bytes(2), &[bits(1, 11, 0)], 12)];
    pub(crate) const THUMB_BRANCH_8: &[Field] = &[Field::new(Unit::Bytes(2), &[bits(1, 8, 0)], 9)];
    const fn thumb_move(from: usize) -> Field {
        const LOW: &[super::Piece] = &[
            bits(0, 8, 0),
            bits(8, 3, 12),
            bits(11, 1, 26),
            bits(12, 4, 16),
        ];
        const HIGH: &[super::Piece] = &[
            bits(16, 8, 0),
            bits(24, 3, 12),
            bits(27, 1, 26),
            bits(28, 4, 16),
        ];
        Field::new(Unit::Halves, if from == 0 { LOW } else { HIGH }, 0)
    }
    /// `MOVW`'s and `MOVT`'s, A32's and T32's.
    pub(crate) const MOVE_LOW: &[Field] = &[Field::new(
        Unit::Word,
        &[bits(0, 12, 0), bits(12, 4, 16)],
        0,
    )];
    pub(crate) const MOVE_HIGH: &[Field] = &[Field::new(
        Unit::Word,
        &[bits(16, 12, 0), bits(28, 4, 16)],
        0,
    )];
    pub(crate) const THUMB_MOVE_LOW: &[Field] = &[thumb_move(0)];
    pub(crate) const THUMB_MOVE_HIGH: &[Field] = &[thumb_move(1)];
    /// A `MOVW` and the `MOVT` after it.
    pub(crate) const MOVES: &[Field] = &[MOVE_LOW[0], MOVE_HIGH[0].past(4)];
    pub(crate) const THUMB_MOVES: &[Field] = &[thumb_move(0), thumb_move(1).past(4)];
}
