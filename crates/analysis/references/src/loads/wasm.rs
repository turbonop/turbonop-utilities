//! WebAssembly's calls: what each passes, as far as the instructions just
//! before it say (its stack's top values, those that are constants).

use rustc_hash::FxHashMap;
use turbonop_wasm_isa::code::{self, Imm};

use super::follow::{ARGUMENTS, Followed, Held, Site, Value};

/// A module's functions, as its calls name them.
pub(super) struct Module<'data> {
    /// Its imported functions' names, by index.
    pub imported: FxHashMap<u64, Vec<u8>>,
    /// Its own functions' addresses, by index.
    functions: FxHashMap<u32, u64>,
    /// How many parameters each has: its imports', then its own.
    parameters: Vec<usize>,
    /// How many results, where that is known.
    results: Vec<Option<usize>>,
    /// The global that holds where its data is, in position-independent
    /// code (whose addresses here are from there).
    memory_base: Option<u32>,
    of: std::marker::PhantomData<&'data ()>,
}

impl<'data> Module<'data> {
    pub(super) fn new(m: &turbonop_wasm::Module<'data>) -> Self {
        let imports = m.imports();
        let imported = (0u64..)
            .zip(imports.iter().filter(|i| i.kind == 0))
            .map(|(n, i)| (n, i.field.to_vec()))
            .collect();
        let memory_base = imports
            .iter()
            .filter(|i| i.kind == 3)
            .position(|i| i.field == b"__memory_base")
            .and_then(|n| u32::try_from(n).ok());
        let code_at = m
            .sections()
            .iter()
            .find(|s| s.id == turbonop_wasm::SECTION_CODE)
            .map_or(0, |s| s.contents_offset);
        let functions = m
            .functions()
            .iter()
            .filter_map(|p| Some((p.index, m.body(p)?.0.wrapping_sub(code_at))))
            .collect();
        let types = m.function_types();
        // (A type: its parameters' count, theirs, and its results'. Each
        // parameter is a byte, but a reference to a type of the module's.)
        let count = |t: &&[u8]| {
            let mut n = 0usize;
            let mut rest = 0;
            for (i, b) in t.iter().take(5).enumerate() {
                n |= usize::from(b & 0x7F) << (7 * i);
                rest = i + 1;
                if b & 0x80 == 0 {
                    break;
                }
            }
            let results = t
                .get(rest..rest.saturating_add(n))
                .filter(|p| p.iter().all(|b| (0x65..=0x7F).contains(b)))
                .and_then(|_| t.get(rest.saturating_add(n)))
                .filter(|b| **b < 0x80);
            (n, results.map(|b| usize::from(*b)))
        };
        let counts: Vec<(usize, Option<usize>)> = types.iter().map(count).collect();
        let (parameters, results) = imports
            .iter()
            .filter(|i| i.kind == 0)
            .map(|i| i.type_index.unwrap_or(u32::MAX))
            .chain(m.function_type_indices())
            .map(|t| {
                counts
                    .get(t as usize)
                    .copied()
                    .unwrap_or((usize::MAX, None))
            })
            .unzip();
        Module {
            imported,
            functions,
            parameters,
            results,
            memory_base,
            of: std::marker::PhantomData,
        }
    }

    /// The calls of the function whose body, at `address`, is `body`.
    pub(super) fn follow(&self, body: &[u8], address: u64) -> Followed {
        let mut out = Followed {
            whole: true,
            ..Followed::default()
        };
        let own = self
            .functions
            .iter()
            .find(|f| *f.1 == address)
            .map(|f| *f.0);
        let own = own.and_then(|f| self.parameters.get(f as usize)).copied();
        let (Some(own), Ok(locals)) = (own.filter(|&n| n != usize::MAX), code::locals(body)) else {
            out.whole = false;
            return out;
        };
        let instructions = body.get(locals.code_start..).unwrap_or_default();
        // (A parameter written anywhere isn't the caller's; and what is in
        // a local written once is that, wherever it is read, or its 0.)
        let mut written: FxHashMap<u32, u32> = FxHashMap::default();
        for (_, i) in code::instructions(instructions) {
            let Ok(i) = i else {
                out.whole = false;
                return out;
            };
            if i.opcode().prefix() == 0
                && matches!(i.opcode().code(), 0x21 | 0x22)
                && let Imm::Index(n) = i.immediates()
            {
                *written.entry(n).or_default() += 1;
            }
        }
        // (The stack's top, from what an instruction not followed leaves:
        // what is under it is unknown.)
        let mut stack: Vec<Option<Held>> = Vec::new();
        let certain = |value| {
            Some(Held {
                value,
                certain: true,
            })
        };
        // (What it has put in locals since the last place control may come
        // to from elsewhere.)
        let mut kept: FxHashMap<u32, Held> = FxHashMap::default();
        let mut once: FxHashMap<u32, Held> = FxHashMap::default();
        let first = address.wrapping_add(locals.code_start as u64);
        for (offset, i) in code::instructions(instructions) {
            let Ok(i) = i else { break };
            let at = first.wrapping_add(offset as u64);
            let plain = (i.opcode().prefix() == 0).then(|| i.opcode().code());
            match (plain, i.immediates()) {
                (Some(0x41), Imm::I32(v)) => {
                    let v = u64::from(v.cast_unsigned());
                    out.addresses
                        .push(turbonop_image::WASM_MEMORY.wrapping_add(v));
                    stack.push(certain(Value::Constant(v)));
                }
                (Some(0x42), Imm::I64(v)) => {
                    stack.push(certain(Value::Constant(v.cast_unsigned())));
                }
                // (local.get, global.get)
                (Some(0x20), Imm::Index(n)) => {
                    let value = match kept.get(&n).or_else(|| once.get(&n)) {
                        Some(held) => Some(*held),
                        None if (n as usize) < own.min(ARGUMENTS) && !written.contains_key(&n) => {
                            certain(Value::Argument(n as u8))
                        }
                        None => None,
                    };
                    stack.push(value);
                }
                // (local.set, local.tee)
                (Some(op @ (0x21 | 0x22)), Imm::Index(n)) => {
                    let value = stack.pop().flatten();
                    match value {
                        Some(v) => kept.insert(n, v),
                        None => kept.remove(&n),
                    };
                    if let (Some(v), Some(1), true) = (value, written.get(&n), n as usize >= own) {
                        let doubtful = Held {
                            certain: false,
                            ..v
                        };
                        once.insert(n, doubtful);
                    }
                    if op == 0x22 {
                        stack.push(value);
                    }
                }
                (Some(0x23), Imm::Index(n)) => {
                    stack.push(certain(Value::Constant(0)).filter(|_| self.memory_base == Some(n)));
                }
                // (i32.add)
                (Some(0x6A), _) => {
                    let sum = match (stack.pop().flatten(), stack.pop().flatten()) {
                        (Some(a), Some(b)) => match (a.value, b.value) {
                            (Value::Constant(x), Value::Constant(y)) => Some(Held {
                                value: Value::Constant(x.wrapping_add(y) & 0xFFFF_FFFF),
                                certain: a.certain && b.certain,
                            }),
                            _ => None,
                        },
                        _ => None,
                    };
                    stack.push(sum);
                }
                // (call, return_call)
                (Some(0x10 | 0x12), Imm::Index(f)) => {
                    let to = match self.functions.get(&f) {
                        Some(&a) => Value::Address(a),
                        None => Value::Import(u64::from(f)),
                    };
                    let taken = self.parameters.get(f as usize).copied();
                    let taken = taken.filter(|&n| n != usize::MAX);
                    let argument = |n: usize| {
                        let up = taken?.checked_sub(n)?;
                        *stack.get(stack.len().checked_sub(up)?)?
                    };
                    let arguments = std::array::from_fn(argument);
                    out.sites.push(Site {
                        at,
                        to,
                        arguments,
                        base: None,
                    });
                    match taken.and_then(|n| stack.len().checked_sub(n)) {
                        Some(left) => stack.truncate(left),
                        None => stack.clear(),
                    }
                    match self.results.get(f as usize) {
                        Some(Some(0)) => {}
                        Some(Some(1)) => stack.push(certain(Value::Result(at))),
                        _ => stack.clear(),
                    }
                }
                (Some(0x01), _) => {}
                // (Loads, conversions, comparisons, arithmetic: what they
                // take, and a number that isn't known.)
                (Some(op), _) if let Some(taken) = takes(op) => {
                    stack.truncate(stack.len().saturating_sub(taken));
                    stack.push(None);
                }
                // (drop; a store)
                (Some(op @ (0x1A | 0x36..=0x3E)), _) => {
                    let taken = if op == 0x1A { 1 } else { 2 };
                    stack.truncate(stack.len().saturating_sub(taken));
                }
                // (loop, else, catch, end, catch_all: where control comes
                // from elsewhere.)
                (Some(0x03 | 0x05 | 0x07 | 0x0B | 0x19), _) => {
                    stack.clear();
                    kept.clear();
                }
                _ => stack.clear(),
            }
        }
        out.addresses.sort_unstable();
        out.addresses.dedup();
        out
    }
}

/// How many values an instruction (of one byte) that leaves one takes: a
/// `select`, a load, a comparison, arithmetic, or a conversion.
fn takes(opcode: u32) -> Option<usize> {
    Some(match opcode {
        // (select)
        0x1B => 3,
        // (Loads, `memory.grow`; `eqz`, `clz` and its like, `abs` and its
        // like; the conversions.)
        0x28..=0x35 | 0x40 | 0x45 | 0x50 | 0x67..=0x69 | 0x79..=0x7B | 0x8B..=0x91 => 1,
        0x99..=0x9F | 0xA7..=0xC4 => 1,
        0x46..=0x4F | 0x51..=0x66 | 0x6B..=0x78 | 0x7C..=0x8A | 0x92..=0x98 => 2,
        0xA0..=0xA6 => 2,
        _ => return None,
    })
}
