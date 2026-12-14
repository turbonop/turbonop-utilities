//! Why a relocation can't be applied, as link.exe says it.

use crate::address::Rva;
use crate::diagnostic::Code;
use crate::layout::Target;
use turbonop_coff::Machine;
use turbonop_coff::relocation::{Types, amd64};

/// Why a relocation can't be applied.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BadFixup {
    /// What it changes isn't all in its section (LNK1430).
    PastSection,
    /// Its type isn't one of the machine's that a linker applies (LNK1190).
    UnknownType,
    /// Its symbol isn't in the image.
    NoTarget,
    /// A branch to what isn't on an instruction's 4 bytes (LNK2008).
    BranchMisaligned,
    /// Its symbol is too far from it for its field (LNK2013).
    OutOfReach,
    /// A 7-bit offset in a section, past 127 (LNK2014).
    SectionTooLarge,
    /// The instruction there (`instruction`) isn't one it is for (LNK2040).
    WrongInstruction { instruction: u32 },
    /// The target isn't as aligned as the instruction's access needs: its
    /// low 12 bits, and the access's size (LNK2048).
    Misaligned {
        instruction: u32,
        offset: u32,
        size: u32,
    },
}

/// A relocation as a message tells of it.
pub struct Fixup<'a> {
    pub types: Types,
    pub kind: u16,
    /// Its symbol's name.
    pub symbol: &'a str,
    pub target: Target,
    /// The number of its section in its object (from 1).
    pub section: u32,
    /// Where in that section it is.
    pub offset: u32,
    /// The address (RVA) it is at.
    pub rva: Rva,
}

/// A relocation type's name, as link.exe's messages have it.
pub fn type_name(types: Types, kind: u16) -> &'static str {
    let (machine, kind) = match types {
        Types::I386 => (Machine::I386, kind),
        // (REL32_1 to REL32_5: by REL32's name.)
        Types::Amd64 if (amd64::REL32..=amd64::REL32_5).contains(&kind) => {
            (Machine::AMD64, amd64::REL32)
        }
        Types::Amd64 => (Machine::AMD64, kind),
        Types::Arm => (Machine::ARMNT, kind),
        Types::Arm64 => (Machine::ARM64, kind),
    };
    turbonop_coff::relocation::name(machine, kind).unwrap_or("unknown")
}

impl BadFixup {
    /// link.exe's error for `fixup`: its number (if it has one) and text.
    pub fn message(self, fixup: &Fixup<'_>) -> (Option<Code>, String) {
        let Fixup {
            types,
            kind,
            symbol,
            section,
            offset,
            rva,
            ..
        } = *fixup;
        let name = type_name(types, kind);
        let target = match fixup.target {
            Target::Rva(rva) => rva.raw(),
            Target::Absolute(value) => crate::low32(value),
            Target::None => 0,
        };
        match self {
            BadFixup::PastSection => (
                Some(Code::FIXUP_PAST_SECTION),
                format!(
                    "a relocation reaches past the end of section 0x{section:X}, at offset 0x{offset:X}"
                ),
            ),
            BadFixup::UnknownType => (
                Some(Code::UNKNOWN_FIXUP_TYPE),
                format!("unknown relocation type 0x{kind:04X}"),
            ),
            BadFixup::NoTarget => (
                None,
                format!(
                    "relocation {name} in section 0x{section:X} at offset 0x{offset:X} to \
                     '{symbol}', which is not in the image"
                ),
            ),
            BadFixup::BranchMisaligned => (
                Some(Code::MISALIGNED_BRANCH),
                format!(
                    "relocation {name} to '{symbol}' ({target:08X}): a branch's target must be on a multiple of 4 bytes"
                ),
            ),
            BadFixup::OutOfReach => (
                Some(Code::FIXUP_OUT_OF_REACH),
                format!("{name} relocation can't reach '{symbol}': it is too far away"),
            ),
            BadFixup::SectionTooLarge => (
                Some(Code::SECTION_OFFSET_TOO_LARGE),
                format!("'{symbol}' is too far into .tls for a thread-local relocation"),
            ),
            BadFixup::WrongInstruction { instruction } => (
                Some(Code::FIXUP_ON_OTHER_INSTRUCTION),
                format!(
                    "relocation {name} to '{symbol}' ({target:08X}) doesn't suit the instruction it is on ({instruction:08X}), in section 0x{section:X} at offset 0x{offset:X}"
                ),
            ),
            BadFixup::Misaligned {
                instruction,
                offset: low,
                size,
            } => (
                Some(Code::MISALIGNED_TARGET),
                format!(
                    "relocation {name} to '{symbol}' ({target:08X}) can't be encoded in the instruction {instruction:08X} (RVA {rva:08X}), in section 0x{section:X} at offset 0x{offset:X}: the target's low bits are {low:X}, and it must be on a multiple of {size} bytes"
                ),
            ),
        }
    }
}
