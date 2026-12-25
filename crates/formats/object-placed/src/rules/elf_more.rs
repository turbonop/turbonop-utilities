//! ELF's relocation types: LoongArch's, PowerPC's, and MIPS's.

use turbonop_elf::relocation::{loongarch as larch, mips as mips32, ppc, ppc64};

use super::{BYTES_1, BYTES_2, BYTES_4, BYTES_8, From, Of, Operation, Rule};
use crate::field::{Field, Unit, bits};

pub(super) fn loongarch(kind: u32) -> Rule {
    use larch::*;
    const fn upper(from: u8) -> Field {
        const FROM_12: &[crate::field::Piece] = &[bits(12, 20, 5)];
        const FROM_18: &[crate::field::Piece] = &[bits(18, 20, 5)];
        const FROM_32: &[crate::field::Piece] = &[bits(32, 20, 5)];
        Field::new(
            Unit::Little,
            match from {
                12 => FROM_12,
                18 => FROM_18,
                _ => FROM_32,
            },
            0,
        )
    }
    const LOW: Field = Field::new(Unit::Little, &[bits(0, 12, 10)], 0);
    const HIGHEST: Field = Field::new(Unit::Little, &[bits(52, 12, 10)], 0);
    const OFFSET_16: Field = Field::new(Unit::Little, &[bits(2, 16, 10)], 0);
    const BRANCH_16: &[Field] = &[Field::new(Unit::Little, &[bits(2, 16, 10)], 18)];
    const BRANCH_21: &[Field] = &[Field::new(
        Unit::Little,
        &[bits(2, 16, 10), bits(18, 5, 0)],
        23,
    )];
    const BRANCH_26: &[Field] = &[Field::new(
        Unit::Little,
        &[bits(2, 16, 10), bits(18, 10, 0)],
        28,
    )];
    const PC_20: &[Field] = &[Field::new(Unit::Little, &[bits(2, 20, 5)], 22)];
    const PAGE: &[Field] = &[upper(12).rounded(0x800)];
    const CALL: &[Field] = &[upper(18).rounded(0x2_0000), OFFSET_16.past(4)];
    const UPPER_12: &[Field] = &[upper(12)];
    const UPPER_32: &[Field] = &[upper(32)];
    const SIX: &[Field] = &[Field::new(Unit::Bytes(1), &[bits(0, 6, 0)], 0)];
    let add = |fields| Rule::address(fields).doing(Operation::Add);
    let subtract = |fields| Rule::address(fields).doing(Operation::Subtract);
    let slot = |fields| Rule::new(Of::Slot, From::Zero, fields);
    match kind {
        R_LARCH_NONE | R_LARCH_RELAX | R_LARCH_ALIGN | R_LARCH_MARK_LA | R_LARCH_MARK_PCREL
        | R_LARCH_ADD_ULEB128 | R_LARCH_SUB_ULEB128 => Rule::NOTHING,
        R_LARCH_32 => Rule::address(BYTES_4),
        R_LARCH_64 => Rule::address(BYTES_8),
        R_LARCH_ADD6 => add(SIX),
        R_LARCH_ADD8 => add(BYTES_1),
        R_LARCH_ADD16 => add(BYTES_2),
        R_LARCH_ADD32 => add(BYTES_4),
        R_LARCH_ADD64 => add(BYTES_8),
        R_LARCH_SUB6 => subtract(SIX),
        R_LARCH_SUB8 => subtract(BYTES_1),
        R_LARCH_SUB16 => subtract(BYTES_2),
        R_LARCH_SUB32 => subtract(BYTES_4),
        R_LARCH_SUB64 => subtract(BYTES_8),
        R_LARCH_32_PCREL => Rule::relative(BYTES_4),
        R_LARCH_64_PCREL => Rule::relative(BYTES_8),
        R_LARCH_B16 => Rule::relative(BRANCH_16),
        R_LARCH_B21 => Rule::relative(BRANCH_21),
        R_LARCH_B26 => Rule::relative(BRANCH_26),
        R_LARCH_PCREL20_S2 => Rule::relative(PC_20),
        R_LARCH_CALL36 => Rule::relative(CALL),
        R_LARCH_PCALA_HI20 => Rule::new(Of::Symbol, From::Page, PAGE),
        R_LARCH_GOT_PC_HI20 => Rule::new(Of::Slot, From::Page, PAGE),
        R_LARCH_PCADD_HI20 => Rule::relative(PAGE),
        R_LARCH_GOT_PCADD_HI20 => Rule::new(Of::Slot, From::Place, PAGE),
        R_LARCH_PCADD_LO12 | R_LARCH_GOT_PCADD_LO12 => Rule::new(Of::UpperPart, From::Zero, &[LOW]),
        R_LARCH_PCALA_LO12 | R_LARCH_ABS_LO12 => Rule::address(&[LOW]),
        R_LARCH_GOT_PC_LO12 | R_LARCH_GOT_LO12 => slot(&[LOW]),
        R_LARCH_ABS_HI20 => Rule::address(UPPER_12),
        R_LARCH_GOT_HI20 => slot(UPPER_12),
        R_LARCH_ABS64_LO20 => Rule::address(UPPER_32),
        R_LARCH_ABS64_HI12 => Rule::address(&[HIGHEST]),
        R_LARCH_GOT64_LO20 => slot(UPPER_32),
        R_LARCH_GOT64_HI12 => slot(&[HIGHEST]),
        _ => Rule::UNREAD,
    }
}

/// PowerPC's halfword fields (at the halfword itself, whichever the byte
/// order), and its branches.
mod power {
    use super::{Field, Unit, bits};

    const HALF: Unit = Unit::Bytes(2);
    pub(super) const WHOLE: &[Field] = &[Field::new(HALF, &[bits(0, 16, 0)], 16)];
    pub(super) const LOW: &[Field] = &[Field::new(HALF, &[bits(0, 16, 0)], 0)];
    pub(super) const HIGH: &[Field] = &[Field::new(HALF, &[bits(16, 16, 0)], 0)];
    pub(super) const HIGH_ADJUSTED: &[Field] = &[HIGH[0].rounded(0x8000)];
    pub(super) const HIGHER: &[Field] = &[Field::new(HALF, &[bits(32, 16, 0)], 0)];
    pub(super) const HIGHER_ADJUSTED: &[Field] = &[HIGHER[0].rounded(0x8000)];
    pub(super) const HIGHEST: &[Field] = &[Field::new(HALF, &[bits(48, 16, 0)], 0)];
    pub(super) const HIGHEST_ADJUSTED: &[Field] = &[HIGHEST[0].rounded(0x8000)];
    // (The two low bits are the instruction's.)
    pub(super) const WORDS: &[Field] = &[Field::new(HALF, &[bits(2, 14, 2)], 16)];
    pub(super) const LOW_WORDS: &[Field] = &[Field::new(HALF, &[bits(2, 14, 2)], 0)];
    pub(super) const BRANCH_24: &[Field] = &[Field::new(Unit::Word, &[bits(2, 24, 2)], 26)];
    pub(super) const BRANCH_14: &[Field] = &[Field::new(Unit::Word, &[bits(2, 14, 2)], 16)];
    pub(super) const PREFIXED: &[Field] = &[Field::new(
        Unit::Prefixed,
        &[bits(0, 16, 0), bits(16, 18, 32)],
        34,
    )];
}

pub(super) fn powerpc(kind: u32) -> Rule {
    use ppc::*;
    let slot = |fields| Rule::new(Of::Slot, From::Table, fields);
    match kind {
        R_PPC_NONE => Rule::NOTHING,
        R_PPC_ADDR32 | R_PPC_UADDR32 => Rule::address(BYTES_4),
        R_PPC_ADDR16 | R_PPC_UADDR16 => Rule::address(power::WHOLE),
        R_PPC_ADDR16_LO => Rule::address(power::LOW),
        R_PPC_ADDR16_HI => Rule::address(power::HIGH),
        R_PPC_ADDR16_HA => Rule::address(power::HIGH_ADJUSTED),
        R_PPC_ADDR24 => Rule::address(power::BRANCH_24),
        R_PPC_ADDR14 | R_PPC_ADDR14_BRTAKEN | R_PPC_ADDR14_BRNTAKEN => {
            Rule::address(power::BRANCH_14)
        }
        R_PPC_REL24 | R_PPC_LOCAL24PC | R_PPC_PLTREL24 => Rule::relative(power::BRANCH_24),
        R_PPC_REL14 | R_PPC_REL14_BRTAKEN | R_PPC_REL14_BRNTAKEN => {
            Rule::relative(power::BRANCH_14)
        }
        R_PPC_REL32 | R_PPC_PLTREL32 => Rule::relative(BYTES_4),
        R_PPC_REL16 => Rule::relative(power::WHOLE),
        R_PPC_REL16_LO => Rule::relative(power::LOW),
        R_PPC_REL16_HI => Rule::relative(power::HIGH),
        R_PPC_REL16_HA => Rule::relative(power::HIGH_ADJUSTED),
        R_PPC_GOT16 => slot(power::WHOLE),
        R_PPC_GOT16_LO => slot(power::LOW),
        R_PPC_GOT16_HI => slot(power::HIGH),
        R_PPC_GOT16_HA => slot(power::HIGH_ADJUSTED),
        _ => Rule::UNREAD,
    }
}

pub(super) fn powerpc64(kind: u32) -> Rule {
    use ppc64::*;
    // (The table of contents' pointer is the global pointer.)
    let contents = |fields| Rule::new(Of::Symbol, From::Pointer, fields);
    let slot = |fields| Rule::new(Of::Slot, From::Pointer, fields);
    match kind {
        R_PPC64_NONE | R_PPC64_PCREL_OPT => Rule::NOTHING,
        R_PPC64_ADDR64 => Rule::address(BYTES_8),
        R_PPC64_ADDR32 => Rule::address(BYTES_4),
        R_PPC64_ADDR16 => Rule::address(power::WHOLE),
        R_PPC64_ADDR16_LO => Rule::address(power::LOW),
        R_PPC64_ADDR16_HI | R_PPC64_ADDR16_HIGH => Rule::address(power::HIGH),
        R_PPC64_ADDR16_HA | R_PPC64_ADDR16_HIGHA => Rule::address(power::HIGH_ADJUSTED),
        R_PPC64_ADDR16_HIGHER => Rule::address(power::HIGHER),
        R_PPC64_ADDR16_HIGHERA => Rule::address(power::HIGHER_ADJUSTED),
        R_PPC64_ADDR16_HIGHEST => Rule::address(power::HIGHEST),
        R_PPC64_ADDR16_HIGHESTA => Rule::address(power::HIGHEST_ADJUSTED),
        R_PPC64_ADDR16_DS => Rule::address(power::WORDS),
        R_PPC64_ADDR16_LO_DS => Rule::address(power::LOW_WORDS),
        R_PPC64_ADDR24 => Rule::address(power::BRANCH_24),
        R_PPC64_REL24 | R_PPC64_REL24_NOTOC => Rule::relative(power::BRANCH_24),
        R_PPC64_REL14 | R_PPC64_REL14_BRTAKEN | R_PPC64_REL14_BRNTAKEN => {
            Rule::relative(power::BRANCH_14)
        }
        R_PPC64_REL32 => Rule::relative(BYTES_4),
        R_PPC64_REL64 => Rule::relative(BYTES_8),
        R_PPC64_REL16 => Rule::relative(power::WHOLE),
        R_PPC64_REL16_LO => Rule::relative(power::LOW),
        R_PPC64_REL16_HI => Rule::relative(power::HIGH),
        R_PPC64_REL16_HA => Rule::relative(power::HIGH_ADJUSTED),
        R_PPC64_TOC16 => contents(power::WHOLE),
        R_PPC64_TOC16_LO => contents(power::LOW),
        R_PPC64_TOC16_HI => contents(power::HIGH),
        R_PPC64_TOC16_HA => contents(power::HIGH_ADJUSTED),
        R_PPC64_TOC16_DS => contents(power::WORDS),
        R_PPC64_TOC16_LO_DS => contents(power::LOW_WORDS),
        R_PPC64_TOC => Rule::new(Of::Pointer, From::Zero, BYTES_8),
        R_PPC64_GOT16 => slot(power::WHOLE),
        R_PPC64_GOT16_LO => slot(power::LOW),
        R_PPC64_GOT16_HI => slot(power::HIGH),
        R_PPC64_GOT16_HA => slot(power::HIGH_ADJUSTED),
        R_PPC64_GOT16_DS => slot(power::WORDS),
        R_PPC64_GOT16_LO_DS => slot(power::LOW_WORDS),
        R_PPC64_PCREL34 => Rule::relative(power::PREFIXED),
        R_PPC64_GOT_PCREL34 => Rule::new(Of::Slot, From::Place, power::PREFIXED),
        _ => Rule::UNREAD,
    }
}

/// MIPS's fields, in its instructions' unit: [`Unit::Word`], or microMIPS's
/// [`Unit::Halves`].
macro_rules! mips_fields {
    ($name:ident, $unit:expr) => {
        mod $name {
            use super::{Field, Unit, bits};

            pub(super) const WHOLE: &[Field] = &[Field::new($unit, &[bits(0, 16, 0)], 16)];
            pub(super) const LOW: &[Field] = &[Field::new($unit, &[bits(0, 16, 0)], 0)];
            pub(super) const HIGH: &[Field] =
                &[Field::new($unit, &[bits(16, 16, 0)], 0).rounded(0x8000)];
            pub(super) const HIGHER: &[Field] =
                &[Field::new($unit, &[bits(32, 16, 0)], 0).rounded(0x8000_8000)];
            pub(super) const HIGHEST: &[Field] =
                &[Field::new($unit, &[bits(48, 16, 0)], 0).rounded(0x8000_8000_8000)];
        }
    };
}
mips_fields!(classic, Unit::Word);
mips_fields!(micro, Unit::Halves);

pub(super) fn mips(kind: u32) -> Rule {
    use mips32::*;
    const JUMP: &[Field] = &[Field::new(Unit::Word, &[bits(2, 26, 0)], 0)];
    const PC_16: &[Field] = &[Field::new(Unit::Word, &[bits(2, 16, 0)], 18)];
    const PC_18: &[Field] = &[Field::new(Unit::Word, &[bits(3, 18, 0)], 21)];
    const PC_19: &[Field] = &[Field::new(Unit::Word, &[bits(2, 19, 0)], 21)];
    const PC_21: &[Field] = &[Field::new(Unit::Word, &[bits(2, 21, 0)], 23)];
    const PC_26: &[Field] = &[Field::new(Unit::Word, &[bits(2, 26, 0)], 28)];
    const MICRO_JUMP: &[Field] = &[Field::new(Unit::Halves, &[bits(1, 26, 0)], 0)];
    const MICRO_PC_7: &[Field] = &[Field::new(Unit::Bytes(2), &[bits(1, 7, 0)], 8)];
    const MICRO_PC_10: &[Field] = &[Field::new(Unit::Bytes(2), &[bits(1, 10, 0)], 11)];
    const MICRO_PC_16: &[Field] = &[Field::new(Unit::Halves, &[bits(1, 16, 0)], 17)];
    const MICRO_PC_21: &[Field] = &[Field::new(Unit::Halves, &[bits(1, 21, 0)], 22)];
    const MICRO_PC_26: &[Field] = &[Field::new(Unit::Halves, &[bits(1, 26, 0)], 27)];
    let pointer = |fields| Rule::new(Of::Symbol, From::Pointer, fields);
    let slot = |fields| Rule::new(Of::SlotOfSum, From::Pointer, fields);
    let page = |fields| Rule::new(Of::SlotOfPage, From::Pointer, fields);
    let offset = |fields| Rule::new(Of::Symbol, From::OwnPage, fields);
    match kind {
        R_MIPS_NONE => Rule::NOTHING,
        R_MIPS_32 | R_MIPS_REL32 => Rule::address(BYTES_4),
        R_MIPS_64 => Rule::address(BYTES_8),
        R_MIPS_26 => Rule::address(JUMP),
        R_MIPS_HI16 => Rule::address(classic::HIGH),
        R_MIPS_LO16 => Rule::address(classic::LOW),
        R_MIPS_HIGHER => Rule::address(classic::HIGHER),
        R_MIPS_HIGHEST => Rule::address(classic::HIGHEST),
        R_MIPS_GPREL16 | R_MIPS_LITERAL => pointer(classic::WHOLE),
        R_MIPS_GPREL32 => pointer(BYTES_4),
        R_MIPS_GOT16 | R_MIPS_CALL16 | R_MIPS_GOT_DISP => slot(classic::WHOLE),
        R_MIPS_GOT_PAGE => page(classic::WHOLE),
        R_MIPS_GOT_OFST => offset(classic::LOW),
        R_MIPS_GOT_HI16 | R_MIPS_CALL_HI16 => slot(classic::HIGH),
        R_MIPS_GOT_LO16 | R_MIPS_CALL_LO16 => slot(classic::LOW),
        R_MIPS_PC16 => Rule::relative(PC_16),
        R_MIPS_PC18_S3 => Rule::new(Of::Symbol, From::PlaceOfEight, PC_18),
        R_MIPS_PC19_S2 => Rule::relative(PC_19),
        R_MIPS_PC21_S2 => Rule::relative(PC_21),
        R_MIPS_PC26_S2 => Rule::relative(PC_26),
        R_MIPS_PCHI16 => Rule::relative(classic::HIGH),
        R_MIPS_PCLO16 => Rule::relative(classic::LOW),
        R_MIPS_PC32 => Rule::relative(BYTES_4),
        R_MICROMIPS_26_S1 => Rule::address(MICRO_JUMP),
        R_MICROMIPS_HI16 => Rule::address(micro::HIGH),
        R_MICROMIPS_LO16 | R_MICROMIPS_HI0_LO16 => Rule::address(micro::LOW),
        R_MICROMIPS_HIGHER => Rule::address(micro::HIGHER),
        R_MICROMIPS_HIGHEST => Rule::address(micro::HIGHEST),
        R_MICROMIPS_GPREL16 | R_MICROMIPS_LITERAL => pointer(micro::WHOLE),
        R_MICROMIPS_GOT16 | R_MICROMIPS_CALL16 | R_MICROMIPS_GOT_DISP => slot(micro::WHOLE),
        R_MICROMIPS_GOT_PAGE => page(micro::WHOLE),
        R_MICROMIPS_GOT_OFST => offset(micro::LOW),
        R_MICROMIPS_GOT_HI16 | R_MICROMIPS_CALL_HI16 => slot(micro::HIGH),
        R_MICROMIPS_GOT_LO16 | R_MICROMIPS_CALL_LO16 => slot(micro::LOW),
        R_MICROMIPS_PC7_S1 => Rule::relative(MICRO_PC_7),
        R_MICROMIPS_PC10_S1 => Rule::relative(MICRO_PC_10),
        R_MICROMIPS_PC16_S1 => Rule::relative(MICRO_PC_16),
        R_MICROMIPS_PC21_S1 => Rule::relative(MICRO_PC_21),
        R_MICROMIPS_PC26_S1 => Rule::relative(MICRO_PC_26),
        // (Which function a call by a register is of: nothing to put.)
        R_MIPS_JALR | R_MICROMIPS_JALR => Rule::address(&[]),
        _ => Rule::UNREAD,
    }
}
