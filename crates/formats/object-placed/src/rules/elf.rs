//! ELF's relocation types: x86's, ARM's, and RISC-V's (the others are
//! `elf_more`'s).

use turbonop_elf::Machine;
use turbonop_elf::relocation::{aarch64, arm as arm32, i386, riscv, x86_64};

use super::{BYTES_1, BYTES_2, BYTES_4, BYTES_8, From, Of, Operation, Rule, arm, arm64, elf_more};
use crate::field::{Field, Unit, bits};

/// What relocation type `kind` asks for; `before`, the 2 bytes before its
/// place (x86's: an operand's form says how the entry is reached).
pub(crate) fn rule(machine: Machine, kind: u32, before: [u8; 2]) -> Rule {
    let rule = match machine {
        Machine::X86_64 => x86_64(kind),
        Machine::I386 | Machine::IAMCU => i386(kind, before),
        Machine::AARCH64 => aarch64(kind),
        Machine::ARM => arm(kind),
        Machine::RISCV => riscv(kind),
        Machine::LOONGARCH => elf_more::loongarch(kind),
        Machine::PPC => elf_more::powerpc(kind),
        Machine::PPC64 => elf_more::powerpc64(kind),
        Machine::MIPS | Machine::MIPS_RS3_LE => elf_more::mips(kind),
        _ => Rule::UNREAD,
    };
    if rule == Rule::UNREAD && is_thread_local(machine, kind) {
        return Rule::THREAD;
    }
    rule
}

/// Whether relocation type `kind` is one of the thread-local models', by
/// its name.
fn is_thread_local(machine: Machine, kind: u32) -> bool {
    turbonop_elf::relocation_name(machine, kind).is_some_and(|n| {
        ["TLS", "TPREL", "TPOFF", "DTP"]
            .iter()
            .any(|t| n.contains(t))
    })
}

const SLOT_4: Rule = Rule::new(Of::Slot, From::Place, BYTES_4);

fn x86_64(kind: u32) -> Rule {
    use x86_64::*;
    match kind {
        R_X86_64_NONE => Rule::NOTHING,
        R_X86_64_64 => Rule::address(BYTES_8),
        R_X86_64_32 | R_X86_64_32S => Rule::address(BYTES_4),
        R_X86_64_16 => Rule::address(BYTES_2),
        R_X86_64_8 => Rule::address(BYTES_1),
        R_X86_64_PC64 => Rule::relative(BYTES_8),
        R_X86_64_PC32 | R_X86_64_PLT32 => Rule::relative(BYTES_4),
        R_X86_64_PC16 => Rule::relative(BYTES_2),
        R_X86_64_PC8 => Rule::relative(BYTES_1),
        R_X86_64_GOTPCREL
        | R_X86_64_GOTPCRELX
        | R_X86_64_REX_GOTPCRELX
        | R_X86_64_CODE_4_GOTPCRELX => SLOT_4,
        R_X86_64_GOTPCREL64 => Rule::new(Of::Slot, From::Place, BYTES_8),
        R_X86_64_GOT32 => Rule::new(Of::Slot, From::Table, BYTES_4),
        R_X86_64_GOT64 | R_X86_64_GOTPLT64 => Rule::new(Of::Slot, From::Table, BYTES_8),
        R_X86_64_GOTOFF64 | R_X86_64_PLTOFF64 => Rule::new(Of::Symbol, From::Table, BYTES_8),
        R_X86_64_GOTPC32 => Rule::new(Of::Table, From::Place, BYTES_4),
        R_X86_64_GOTPC64 => Rule::new(Of::Table, From::Place, BYTES_8),
        _ => Rule::UNREAD,
    }
}

fn i386(kind: u32, before: [u8; 2]) -> Rule {
    use i386::*;
    match kind {
        R_386_NONE => Rule::NOTHING,
        R_386_32 => Rule::address(BYTES_4),
        R_386_16 => Rule::address(BYTES_2),
        R_386_8 => Rule::address(BYTES_1),
        R_386_PC32 | R_386_PLT32 => Rule::relative(BYTES_4),
        R_386_PC16 => Rule::relative(BYTES_2),
        R_386_PC8 => Rule::relative(BYTES_1),
        // (With no base register, the entry's address: the operand's form
        // byte, just before it, says so.)
        R_386_GOT32X | R_386_GOT32 if before[1] & 0xC7 == 0x05 => {
            Rule::new(Of::Slot, From::Zero, BYTES_4)
        }
        R_386_GOT32X | R_386_GOT32 => Rule::new(Of::Slot, From::Table, BYTES_4),
        R_386_GOTOFF => Rule::new(Of::Symbol, From::Table, BYTES_4),
        R_386_GOTPC => Rule::new(Of::Table, From::Place, BYTES_4),
        _ => Rule::UNREAD,
    }
}

fn aarch64(kind: u32) -> Rule {
    use aarch64::*;
    let page = |of: Of| Rule::new(of, From::Page, arm64::ADRP);
    let of_slot = |fields: &'static [Field]| Rule::new(Of::Slot, From::Zero, fields);
    match kind {
        R_AARCH64_NONE => Rule::NOTHING,
        R_AARCH64_ABS64 | R_AARCH64_FUNCINIT64 => Rule::address(BYTES_8),
        R_AARCH64_ABS32 | R_AARCH64_P32_ABS32 => Rule::address(BYTES_4),
        R_AARCH64_ABS16 | R_AARCH64_P32_ABS16 => Rule::address(BYTES_2),
        R_AARCH64_PREL64 => Rule::relative(BYTES_8),
        R_AARCH64_PREL32 | R_AARCH64_PLT32 | R_AARCH64_P32_PREL32 | R_AARCH64_P32_PLT32 => {
            Rule::relative(BYTES_4)
        }
        R_AARCH64_PREL16 | R_AARCH64_P32_PREL16 => Rule::relative(BYTES_2),
        R_AARCH64_GOTPCREL32 => SLOT_4,
        R_AARCH64_CALL26 | R_AARCH64_JUMP26 | R_AARCH64_P32_CALL26 | R_AARCH64_P32_JUMP26 => {
            Rule::relative(arm64::BRANCH_26)
        }
        R_AARCH64_CONDBR19
        | R_AARCH64_LD_PREL_LO19
        | R_AARCH64_P32_CONDBR19
        | R_AARCH64_P32_LD_PREL_LO19 => Rule::relative(arm64::BRANCH_19),
        R_AARCH64_TSTBR14 | R_AARCH64_P32_TSTBR14 => Rule::relative(arm64::BRANCH_14),
        R_AARCH64_ADR_PREL_LO21 | R_AARCH64_P32_ADR_PREL_LO21 => Rule::relative(arm64::ADR),
        R_AARCH64_ADR_PREL_PG_HI21
        | R_AARCH64_ADR_PREL_PG_HI21_NC
        | R_AARCH64_P32_ADR_PREL_PG_HI21 => page(Of::Symbol),
        R_AARCH64_ADD_ABS_LO12_NC
        | R_AARCH64_LDST8_ABS_LO12_NC
        | R_AARCH64_P32_ADD_ABS_LO12_NC
        | R_AARCH64_P32_LDST8_ABS_LO12_NC => Rule::address(arm64::LOW_12[0]),
        R_AARCH64_LDST16_ABS_LO12_NC | R_AARCH64_P32_LDST16_ABS_LO12_NC => {
            Rule::address(arm64::LOW_12[1])
        }
        R_AARCH64_LDST32_ABS_LO12_NC | R_AARCH64_P32_LDST32_ABS_LO12_NC => {
            Rule::address(arm64::LOW_12[2])
        }
        R_AARCH64_LDST64_ABS_LO12_NC | R_AARCH64_P32_LDST64_ABS_LO12_NC => {
            Rule::address(arm64::LOW_12[3])
        }
        R_AARCH64_LDST128_ABS_LO12_NC | R_AARCH64_P32_LDST128_ABS_LO12_NC => {
            Rule::address(arm64::LOW_12[4])
        }
        R_AARCH64_MOVW_UABS_G0 | R_AARCH64_MOVW_UABS_G0_NC => Rule::address(arm64::MOVE[0]),
        R_AARCH64_MOVW_UABS_G1 | R_AARCH64_MOVW_UABS_G1_NC => Rule::address(arm64::MOVE[1]),
        R_AARCH64_MOVW_UABS_G2 | R_AARCH64_MOVW_UABS_G2_NC => Rule::address(arm64::MOVE[2]),
        R_AARCH64_MOVW_UABS_G3 => Rule::address(arm64::MOVE[3]),
        R_AARCH64_ADR_GOT_PAGE | R_AARCH64_AUTH_ADR_GOT_PAGE | R_AARCH64_P32_ADR_GOT_PAGE => {
            page(Of::Slot)
        }
        R_AARCH64_LD64_GOT_LO12_NC | R_AARCH64_AUTH_LD64_GOT_LO12_NC => of_slot(arm64::LOW_12[3]),
        R_AARCH64_P32_LD32_GOT_LO12_NC => of_slot(arm64::LOW_12[2]),
        R_AARCH64_AUTH_GOT_ADD_LO12_NC => of_slot(arm64::LOW_12[0]),
        R_AARCH64_GOT_LD_PREL19 | R_AARCH64_AUTH_GOT_LD_PREL19 | R_AARCH64_P32_GOT_LD_PREL19 => {
            Rule::new(Of::Slot, From::Place, arm64::BRANCH_19)
        }
        // (From the table's page: the table is laid out on one.)
        R_AARCH64_LD64_GOTPAGE_LO15 | R_AARCH64_LD64_GOTOFF_LO15 => {
            Rule::new(Of::Slot, From::Table, arm64::LOW_15)
        }
        _ => Rule::UNREAD,
    }
}

fn arm(kind: u32) -> Rule {
    use arm32::*;
    const PREL31: &[Field] = &[Field::new(Unit::Word, &[bits(0, 31, 0)], 31)];
    match kind {
        R_ARM_NONE | R_ARM_V4BX => Rule::NOTHING,
        R_ARM_ABS32 | R_ARM_TARGET1 | R_ARM_ABS32_NOI => Rule::address(BYTES_4),
        R_ARM_REL32 | R_ARM_REL32_NOI => Rule::relative(BYTES_4),
        R_ARM_PREL31 => Rule::relative(PREL31),
        R_ARM_CALL | R_ARM_JUMP24 | R_ARM_PC24 | R_ARM_PLT32 => Rule::relative(arm::BRANCH_24),
        R_ARM_THM_CALL | R_ARM_THM_JUMP24 => Rule::relative(arm::THUMB_BRANCH_24),
        R_ARM_THM_JUMP19 => Rule::relative(arm::THUMB_BRANCH_19),
        R_ARM_THM_JUMP11 => Rule::relative(arm::THUMB_BRANCH_11),
        R_ARM_THM_JUMP8 => Rule::relative(arm::THUMB_BRANCH_8),
        R_ARM_MOVW_ABS_NC => Rule::address(arm::MOVE_LOW),
        R_ARM_MOVT_ABS => Rule::address(arm::MOVE_HIGH),
        R_ARM_THM_MOVW_ABS_NC => Rule::address(arm::THUMB_MOVE_LOW),
        R_ARM_THM_MOVT_ABS => Rule::address(arm::THUMB_MOVE_HIGH),
        R_ARM_MOVW_PREL_NC => Rule::relative(arm::MOVE_LOW),
        R_ARM_MOVT_PREL => Rule::relative(arm::MOVE_HIGH),
        R_ARM_THM_MOVW_PREL_NC => Rule::relative(arm::THUMB_MOVE_LOW),
        R_ARM_THM_MOVT_PREL => Rule::relative(arm::THUMB_MOVE_HIGH),
        R_ARM_GOT_PREL | R_ARM_TARGET2 => SLOT_4,
        R_ARM_GOT_ABS => Rule::new(Of::Slot, From::Zero, BYTES_4),
        R_ARM_GOT_BREL => Rule::new(Of::Slot, From::Table, BYTES_4),
        R_ARM_GOTOFF32 => Rule::new(Of::Symbol, From::Table, BYTES_4),
        R_ARM_BASE_PREL => Rule::new(Of::Table, From::Place, BYTES_4),
        _ => Rule::UNREAD,
    }
}

fn riscv(kind: u32) -> Rule {
    use riscv::*;
    const UPPER: Field = Field::new(Unit::Little, &[bits(12, 20, 12)], 0).rounded(0x800);
    const LOW_I: Field = Field::new(Unit::Little, &[bits(0, 12, 20)], 0);
    const LOW_S: Field = Field::new(Unit::Little, &[bits(0, 5, 7), bits(5, 7, 25)], 0);
    const BRANCH: Field = Field::new(
        Unit::Little,
        &[
            bits(1, 4, 8),
            bits(5, 6, 25),
            bits(11, 1, 7),
            bits(12, 1, 31),
        ],
        13,
    );
    const JUMP: Field = Field::new(
        Unit::Little,
        &[
            bits(1, 10, 21),
            bits(11, 1, 20),
            bits(12, 8, 12),
            bits(20, 1, 31),
        ],
        21,
    );
    const SHORT_BRANCH: Field = Field::new(
        Unit::Bytes(2),
        &[
            bits(1, 2, 3),
            bits(3, 2, 10),
            bits(5, 1, 2),
            bits(6, 2, 5),
            bits(8, 1, 12),
        ],
        9,
    );
    const SHORT_JUMP: Field = Field::new(
        Unit::Bytes(2),
        &[
            bits(1, 3, 3),
            bits(4, 1, 11),
            bits(5, 1, 2),
            bits(6, 1, 7),
            bits(7, 1, 6),
            bits(8, 2, 9),
            bits(10, 1, 8),
            bits(11, 1, 12),
        ],
        12,
    );
    const CALL: &[Field] = &[UPPER, LOW_I.past(4)];
    const SIX: &[Field] = &[Field::new(Unit::Bytes(1), &[bits(0, 6, 0)], 0)];
    let add = |fields| Rule::address(fields).doing(Operation::Add);
    let subtract = |fields| Rule::address(fields).doing(Operation::Subtract);
    match kind {
        R_RISCV_NONE | R_RISCV_RELAX | R_RISCV_ALIGN => Rule::NOTHING,
        R_RISCV_64 => Rule::address(BYTES_8),
        R_RISCV_32 | R_RISCV_SET32 => Rule::address(BYTES_4),
        R_RISCV_SET16 => Rule::address(BYTES_2),
        R_RISCV_SET8 => Rule::address(BYTES_1),
        R_RISCV_SET6 => Rule::address(SIX),
        R_RISCV_ADD8 => add(BYTES_1),
        R_RISCV_ADD16 => add(BYTES_2),
        R_RISCV_ADD32 => add(BYTES_4),
        R_RISCV_ADD64 => add(BYTES_8),
        R_RISCV_SUB6 => subtract(SIX),
        R_RISCV_SUB8 => subtract(BYTES_1),
        R_RISCV_SUB16 => subtract(BYTES_2),
        R_RISCV_SUB32 => subtract(BYTES_4),
        R_RISCV_SUB64 => subtract(BYTES_8),
        R_RISCV_32_PCREL | R_RISCV_PLT32 => Rule::relative(BYTES_4),
        R_RISCV_GOT32_PCREL => SLOT_4,
        R_RISCV_CALL | R_RISCV_CALL_PLT => Rule::relative(CALL),
        R_RISCV_PCREL_HI20 => Rule::relative(&[UPPER]),
        R_RISCV_GOT_HI20 => Rule::new(Of::Slot, From::Place, &[UPPER]),
        R_RISCV_PCREL_LO12_I => Rule::new(Of::UpperPart, From::Zero, &[LOW_I]),
        R_RISCV_PCREL_LO12_S => Rule::new(Of::UpperPart, From::Zero, &[LOW_S]),
        R_RISCV_HI20 => Rule::address(&[UPPER]),
        R_RISCV_LO12_I => Rule::address(&[LOW_I]),
        R_RISCV_LO12_S => Rule::address(&[LOW_S]),
        R_RISCV_BRANCH => Rule::relative(&[BRANCH]),
        R_RISCV_JAL => Rule::relative(&[JUMP]),
        R_RISCV_RVC_BRANCH => Rule::relative(&[SHORT_BRANCH]),
        R_RISCV_RVC_JUMP => Rule::relative(&[SHORT_JUMP]),
        // (Numbers in debug information and exception tables: distances
        // within a function.)
        R_RISCV_SET_ULEB128 | R_RISCV_SUB_ULEB128 => Rule::NOTHING,
        _ => Rule::UNREAD,
    }
}
