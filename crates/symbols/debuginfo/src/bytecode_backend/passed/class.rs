//! A class file's code, as its virtual machine runs it: what its locals and
//! operand stack hold.

use turbonop_java::bytecode::{self, Instruction, Operand};
use turbonop_java::stack::stack_effect;
use turbonop_java::types::parse_method_descriptor;
use turbonop_java::{ClassFile, Constant, ConstantPool};

use super::super::{Method, Named, class};
use super::{Held, Machine, Passed, Search, Source, State};

/// `jsr` and `jsr_w`: a compiler's of before Java 6, whose subroutines come
/// back to more than one place.
const SUBROUTINES: [u8; 2] = [168, 201];

struct Code<'c> {
    pool: &'c ConstantPool<'c>,
    /// By offset.
    instructions: Vec<Instruction>,
    locals: usize,
}

impl Code<'_> {
    fn at(&self, offset: u32) -> Option<&Instruction> {
        let i = self
            .instructions
            .binary_search_by_key(&offset, |i| i.pc)
            .ok()?;
        self.instructions.get(i)
    }
}

/// How many slots a method of `descriptor` takes, besides its object.
fn slots(descriptor: &str) -> u32 {
    parse_method_descriptor(descriptor).map_or(0, |d| d.param_slots())
}

impl Machine for Code<'_> {
    fn registers(&self) -> usize {
        self.locals
    }

    fn first_argument(&self) -> usize {
        0
    }

    fn step(&self, offset: u32, state: &mut State) {
        let Some(i) = self.at(offset) else { return };
        let value = i.opcode.value;
        match (value, &i.operand) {
            // ldc, ldc_w
            (18 | 19, Operand::Constant(at)) => {
                state.stack.push(match self.pool.get(*at) {
                    Some(Constant::String { .. }) => Held::of(Source::Text(u32::from(*at))),
                    _ => Held::other(),
                });
            }
            // aload
            (25, Operand::Local(local)) => state.stack.push(state.get(u32::from(*local))),
            (42..=45, _) => state.stack.push(state.get(u32::from(value - 42))),
            // istore ... astore, and those of a fixed slot
            (54..=58, Operand::Local(local)) => store(state, value - 54, u32::from(*local)),
            (59..=78, _) => {
                let of = value - 59;
                store(state, of / 4, u32::from(of % 4));
            }
            // (A string cast to one is itself.)
            (192, _) => {}
            // dup ... swap
            (89..=95, _) => copy(state, value),
            _ => {
                let Some(effect) = stack_effect(i, self.pool) else {
                    state.stack.clear();
                    return;
                };
                for _ in 0..effect.taken {
                    state.pop();
                }
                for _ in 0..effect.put {
                    state.stack.push(Held::other());
                }
            }
        }
    }

    fn argument(&self, offset: u32, slot: u32, state: &State) -> Held {
        let held = || {
            let i = self.at(offset)?;
            let (Operand::Constant(at) | Operand::InvokeInterface { index: at, .. }) = i.operand
            else {
                return None;
            };
            let called = self.pool.member_ref(at).ok()?;
            // (invokestatic has no object.)
            let taken = slots(&called.descriptor) + u32::from(i.opcode.value != 184);
            let above = usize::try_from(taken.checked_sub(slot)?).ok()?;
            state.stack.get(state.stack.len().checked_sub(above)?)
        };
        held().cloned().unwrap_or_else(Held::other)
    }
}

/// A store of an int, long, float, double, or reference (`of`, in that
/// order) to `local`.
fn store(state: &mut State, of: u8, local: u32) {
    let held = state.pop();
    if matches!(of, 1 | 3) {
        state.pop();
        state.set(local.saturating_add(1), Held::other());
    }
    state.set(local, held);
}

/// `dup`, `dup_x1`, `dup_x2`, `dup2`, `dup2_x1`, `dup2_x2`, and `swap`, by
/// their opcodes.
fn copy(state: &mut State, opcode: u8) {
    // How many slots are copied, and how many below them the copy goes.
    let (copied, below) = match opcode {
        89 => (1, 0),
        90 => (1, 1),
        91 => (1, 2),
        92 => (2, 0),
        93 => (2, 1),
        94 => (2, 2),
        _ => {
            let (top, next) = (state.pop(), state.pop());
            state.stack.extend([top, next]);
            return;
        }
    };
    let mut top: Vec<Held> = (0..copied + below).map(|_| state.pop()).collect();
    top.reverse();
    let copy = top[below..].to_vec();
    state.stack.extend(copy);
    state.stack.extend(top);
}

/// The calls that `methods`, of the class file `data`, make of what is
/// looked for.
pub(super) fn passed(data: &[u8], methods: &[(u32, &Method)], search: &Search<'_>) -> Vec<Passed> {
    let Ok(file) = ClassFile::parse(data) else {
        return Vec::new();
    };
    let pool = &file.constant_pool;
    // (Most files name none of them.)
    let named = pool.entries().iter().any(|c| {
        let Constant::NameAndType { name, .. } = c else {
            return false;
        };
        let name = pool.utf8(*name);
        name.is_ok_and(|n| search.names.contains(&*n))
    });
    if !named {
        return Vec::new();
    }
    let mut found = Vec::new();
    for &(index, method) in methods {
        let code = file.methods.get(method.index as usize);
        let Some(code) = code.and_then(turbonop_java::Member::code) else {
            continue;
        };
        let instructions: Vec<Instruction> =
            bytecode::decode(code.code).map_while(Result::ok).collect();
        let mut calls = Vec::new();
        for i in &instructions {
            let (Operand::Constant(at) | Operand::InvokeInterface { index: at, .. }) = i.operand
            else {
                continue;
            };
            if !matches!(i.opcode.value, 182..=185) {
                continue;
            }
            let Ok(called) = pool.member_ref(at) else {
                continue;
            };
            if !search.names.contains(&*called.name) {
                continue;
            }
            let named = Named {
                class: &called.class,
                name: &called.name,
                descriptor: &called.descriptor,
            };
            let wanted = (search.is)(method, &named).into_iter();
            calls.extend(wanted.map(|w| (i.pc, w)));
        }
        if calls.is_empty() {
            continue;
        }
        let has_subroutines = instructions
            .iter()
            .any(|i| SUBROUTINES.contains(&i.opcode.value));
        if has_subroutines {
            let unknown = |&(offset, wanted): &(u32, usize)| Passed::unknown(index, offset, wanted);
            found.extend(calls.iter().map(unknown));
            continue;
        }
        let Some(body) = class::body(&file, method) else {
            continue;
        };
        let machine = Code {
            pool,
            instructions,
            locals: usize::from(code.max_locals),
        };
        let text = |at: u32| {
            let Some(Constant::String { string }) = pool.get(u16::try_from(at).ok()?) else {
                return None;
            };
            Some(pool.utf8(*string).ok()?.into_owned())
        };
        found.extend(search.of(index, &body, &machine, &calls, &text));
    }
    found
}
