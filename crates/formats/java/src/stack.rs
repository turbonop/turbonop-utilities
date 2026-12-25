//! What each instruction takes off the operand stack and puts on it (JVMS
//! 6.5), in slots: a `long` or `double` is two.

use crate::bytecode::{Instruction, Operand};
use crate::constant_pool::{Constant, ConstantPool};
use crate::types::{parse_field_descriptor, parse_method_descriptor};

/// How an instruction changes the operand stack, in slots.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct StackEffect {
    /// How many it takes off (those that it only copies too: `dup` takes one
    /// off and puts two on).
    pub taken: u32,
    /// How many it then puts on.
    pub put: u32,
}

/// `instruction`'s effect on the stack, in a class file whose constants are
/// `pool`; none, if it refers to a constant that isn't what it should be, or
/// is one no class file may have (`breakpoint`).
pub fn stack_effect(instruction: &Instruction, pool: &ConstantPool<'_>) -> Option<StackEffect> {
    let effect = |taken, put| Some(StackEffect { taken, put });
    let field = |at| {
        let descriptor = pool.member_ref(at).ok()?.descriptor;
        Some(u32::from(parse_field_descriptor(&descriptor).ok()?.slots()))
    };
    let call = |descriptor: &str, receiver: u32| {
        let d = parse_method_descriptor(descriptor).ok()?;
        effect(d.param_slots() + receiver, u32::from(d.result.slots()))
    };
    let value = instruction.opcode.value;
    match value {
        // nop, iinc, goto, ret, return, goto_w
        0 | 132 | 167 | 169 | 177 | 200 => effect(0, 0),
        // aconst_null ... iconst_5, fconst_*, bipush, sipush, ldc, ldc_w
        1..=8 | 11..=13 | 16..=19 => effect(0, 1),
        // lconst_*, dconst_*, ldc2_w
        9 | 10 | 14 | 15 | 20 => effect(0, 2),
        // iload, fload, aload; lload, dload; and those of a fixed slot
        21 | 23 | 25 | 26..=29 | 34..=37 | 42..=45 => effect(0, 1),
        22 | 24 | 30..=33 | 38..=41 => effect(0, 2),
        // An array's element.
        46 | 48 | 50..=53 => effect(2, 1),
        47 | 49 => effect(2, 2),
        // istore, fstore, astore; lstore, dstore; and those of a fixed slot
        54 | 56 | 58 | 59..=62 | 67..=70 | 75..=78 => effect(1, 0),
        55 | 57 | 63..=66 | 71..=74 => effect(2, 0),
        79 | 81 | 83..=86 => effect(3, 0),
        80 | 82 => effect(4, 0),
        // pop, pop2, dup, dup_x1, dup_x2, dup2, dup2_x1, dup2_x2, swap
        87 => effect(1, 0),
        88 => effect(2, 0),
        89 => effect(1, 2),
        90 => effect(2, 3),
        91 => effect(3, 4),
        92 => effect(2, 4),
        93 => effect(3, 5),
        94 => effect(4, 6),
        95 => effect(2, 2),
        // Arithmetic: of int and float, then of long and double.
        96..=115 | 126..=131 if value.is_multiple_of(2) => effect(2, 1),
        96..=115 | 126..=131 => effect(4, 2),
        116 | 118 => effect(1, 1),
        117 | 119 => effect(2, 2),
        // (A shift's distance is an int.)
        120 | 122 | 124 => effect(2, 1),
        121 | 123 | 125 => effect(3, 2),
        // i2l, i2d, f2l, f2d; i2f, f2i, i2b, i2c, i2s
        133 | 135 | 140 | 141 => effect(1, 2),
        134 | 139 | 145..=147 => effect(1, 1),
        // l2i, l2f, d2i, d2f; l2d, d2l
        136 | 137 | 142 | 144 => effect(2, 1),
        138 | 143 => effect(2, 2),
        // lcmp, dcmp*; fcmp*
        148 | 151 | 152 => effect(4, 1),
        149 | 150 => effect(2, 1),
        // if*, if_icmp*, if_acmp*, ifnull, ifnonnull
        153..=158 | 198 | 199 => effect(1, 0),
        159..=166 => effect(2, 0),
        // jsr, jsr_w (which put where to come back to)
        168 | 201 => effect(0, 1),
        170 | 171 => effect(1, 0),
        // ireturn, freturn, areturn, athrow; lreturn, dreturn
        172 | 174 | 176 | 191 => effect(1, 0),
        173 | 175 => effect(2, 0),
        178..=181 => {
            let Operand::Constant(at) = instruction.operand else {
                return None;
            };
            let slots = field(at)?;
            match value {
                178 => effect(0, slots),
                179 => effect(slots, 0),
                180 => effect(1, slots),
                _ => effect(1 + slots, 0),
            }
        }
        182..=185 => {
            let (Operand::Constant(at) | Operand::InvokeInterface { index: at, .. }) =
                instruction.operand
            else {
                return None;
            };
            let receiver = u32::from(value != 184);
            call(&pool.member_ref(at).ok()?.descriptor, receiver)
        }
        186 => {
            let Operand::InvokeDynamic { index } = instruction.operand else {
                return None;
            };
            let Constant::InvokeDynamic { name_and_type, .. } = pool.get(index)? else {
                return None;
            };
            call(&pool.name_and_type(*name_and_type).ok()?.1, 0)
        }
        187 => effect(0, 1),
        // newarray, anewarray, arraylength, checkcast, instanceof
        188..=190 | 192 | 193 => effect(1, 1),
        194 | 195 => effect(1, 0),
        197 => match instruction.operand {
            Operand::MultiANewArray { dims, .. } => effect(u32::from(dims), 1),
            _ => None,
        },
        _ => None,
    }
}
