//! COFF's relocation types.

use turbonop_coff::relocation::{Types, amd64, arm, arm64, i386};

use super::arm as arm_fields;
use super::arm64 as arm64_fields;
use super::{BYTES_4, BYTES_8, Rule};

/// What relocation type `kind` asks for; `instruction`, the word at its
/// place.
pub(crate) fn rule(types: Types, kind: u16, instruction: u32) -> Rule {
    match types {
        Types::I386 => match kind {
            i386::DIR32 | i386::DIR32NB => Rule::address(BYTES_4),
            i386::REL32 => Rule::relative(BYTES_4).less(4),
            i386::SECREL | i386::SECREL7 => Rule::THREAD,
            i386::ABSOLUTE | i386::SECTION | i386::TOKEN => Rule::NOTHING,
            _ => Rule::UNREAD,
        },
        Types::Amd64 => match kind {
            amd64::ADDR64 => Rule::address(BYTES_8),
            amd64::ADDR32 | amd64::ADDR32NB => Rule::address(BYTES_4),
            // (`REL32_1` to `REL32_5`: so many bytes follow the field.)
            amd64::REL32..=amd64::REL32_5 => {
                Rule::relative(BYTES_4).less(4 + (kind - amd64::REL32) as u8)
            }
            amd64::SECREL | amd64::SECREL7 => Rule::THREAD,
            amd64::ABSOLUTE | amd64::SECTION | amd64::TOKEN | amd64::PAIR => Rule::NOTHING,
            _ => Rule::UNREAD,
        },
        Types::Arm => match kind {
            arm::ADDR32 | arm::ADDR32NB => Rule::address(BYTES_4),
            arm::REL32 => Rule::relative(BYTES_4).less(4),
            arm::MOV32T => Rule::address(arm_fields::THUMB_MOVES),
            arm::MOV32A => Rule::address(arm_fields::MOVES),
            arm::BRANCH24T | arm::BLX23T => Rule::relative(arm_fields::THUMB_BRANCH_24).less(4),
            arm::BRANCH20T => Rule::relative(arm_fields::THUMB_BRANCH_19).less(4),
            arm::BRANCH24 | arm::BLX24 => Rule::relative(arm_fields::BRANCH_24).less(8),
            arm::SECREL => Rule::THREAD,
            arm::ABSOLUTE | arm::SECTION | arm::TOKEN | arm::PAIR => Rule::NOTHING,
            _ => Rule::UNREAD,
        },
        Types::Arm64 => match kind {
            arm64::ADDR64 => Rule::address(BYTES_8),
            arm64::ADDR32 | arm64::ADDR32NB => Rule::address(BYTES_4),
            arm64::REL32 => Rule::relative(BYTES_4).less(4),
            arm64::BRANCH26 => Rule::relative(arm64_fields::BRANCH_26),
            arm64::BRANCH19 => Rule::relative(arm64_fields::BRANCH_19),
            arm64::BRANCH14 => Rule::relative(arm64_fields::BRANCH_14),
            arm64::REL21 => Rule::relative(arm64_fields::ADR),
            arm64::PAGEBASE_REL21 => {
                Rule::new(super::Of::Symbol, super::From::Page, arm64_fields::ADRP)
            }
            arm64::PAGEOFFSET_12A => Rule::address(arm64_fields::LOW_12[0]),
            arm64::PAGEOFFSET_12L => Rule::address(arm64_fields::low_12_of(instruction)),
            arm64::SECREL | arm64::SECREL_LOW12A | arm64::SECREL_HIGH12A | arm64::SECREL_LOW12L => {
                Rule::THREAD
            }
            arm64::ABSOLUTE | arm64::SECTION | arm64::TOKEN => Rule::NOTHING,
            _ => Rule::UNREAD,
        },
    }
}
