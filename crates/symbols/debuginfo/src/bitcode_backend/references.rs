//! What a bitcode file's functions, variables, and aliases refer to.

use turbonop_hash::Map as HashMap;
use turbonop_llvm_module::{Callee, Constant, FunctionBody, Module, Operand, ValueRef};

use super::{BitcodeInfo, Object, ObjectKind};

/// A reference one object makes to another.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Reference {
    /// Where it is: an instruction, or an object's start.
    pub from: u64,
    /// The object it is to: its address.
    pub to: u64,
    /// Whether it is a call.
    pub call: bool,
}

/// What a reference to an object that a module only declares is to: the
/// one another module of the file defines, if one does.
struct Targets<'i, 'd> {
    info: &'i BitcodeInfo<'d>,
    defined: HashMap<&'i str, u64>,
}

impl<'i, 'd> Targets<'i, 'd> {
    fn new(info: &'i BitcodeInfo<'d>) -> Self {
        let objects = info.contents().objects.iter();
        let open = objects.filter(|o| o.is_defined && !o.is_local && !o.linkage_name.is_empty());
        let mut defined = HashMap::default();
        for o in open {
            defined.entry(o.linkage_name.as_str()).or_insert(o.addr);
        }
        Self { info, defined }
    }

    fn address(&self, module: u32, value: u32) -> Option<u64> {
        let o = self.info.object(module, value)?;
        let elsewhere = || self.defined.get(o.linkage_name.as_str()).copied();
        Some(match o.is_defined {
            true => o.addr,
            false => elsewhere().unwrap_or(o.addr),
        })
    }
}

/// The objects that values `values` are, or are made of, each once: the
/// constants of `body` (or none's) and of `m`.
fn reached(m: &Module<'_>, body: Option<&FunctionBody<'_>>, values: Vec<u32>) -> Vec<u32> {
    let mut seen = std::collections::HashSet::new();
    let mut out = Vec::new();
    let mut stack = values;
    while let Some(v) = stack.pop() {
        if !seen.insert(v) {
            continue;
        }
        match m.value(v) {
            Some(ValueRef::Constant(_)) => {
                stack.extend(m.constant(v).into_iter().flat_map(Constant::operands));
            }
            Some(_) => out.push(v),
            None => {
                let own = body.and_then(|b| b.constant(v));
                stack.extend(own.into_iter().flat_map(Constant::operands));
            }
        }
    }
    out.sort_unstable();
    out
}

/// Every reference of `info`'s objects, by module and object.
pub(super) fn references(info: &BitcodeInfo<'_>) -> Vec<Reference> {
    let targets = Targets::new(info);
    let objects = &info.contents().objects;
    let of_each = turbonop_par::map_balanced(objects, 16, |o| of_object(info, &targets, o));
    of_each.into_iter().flatten().collect()
}

fn of_object(info: &BitcodeInfo<'_>, targets: &Targets<'_, '_>, o: &Object) -> Vec<Reference> {
    let mut out = Vec::new();
    let Some(m) = info.bitcode.modules.get(o.module as usize) else {
        return out;
    };
    let mut add = |from: u64, value: u32, call: bool| {
        if let Some(to) = targets.address(o.module, value) {
            out.push(Reference { from, to, call });
        }
    };
    let of_values = |values: Vec<u32>| reached(m, None, values);
    match m.value(o.value) {
        Some(ValueRef::Global(g)) => {
            let initializer = m.globals.get(g).and_then(|g| g.initializer);
            for v in of_values(initializer.into_iter().collect()) {
                add(o.addr, v, false);
            }
        }
        Some(ValueRef::Alias(a)) => {
            let target = m.aliases.get(a).map(|a| a.target);
            for v in of_values(target.into_iter().collect()) {
                add(o.addr, v, false);
            }
        }
        Some(ValueRef::Function(f)) => {
            let Some(f) = m.functions.get(f) else {
                return out;
            };
            let used = [f.personality, f.prefix, f.prologue];
            for v in of_values(used.into_iter().flatten().collect()) {
                add(o.addr, v, false);
            }
        }
        _ => {}
    }
    let body = match o.kind {
        ObjectKind::Function => info.body(o),
        _ => None,
    };
    let Some((m, body)) = body else { return out };
    let calls: HashMap<u32, Callee> = body
        .calls
        .iter()
        .map(|c| (c.instruction, c.callee))
        .collect();
    let ranges = info.instruction_ranges(o, body);
    for ((n, i), range) in (0u32..).zip(&body.instructions).zip(ranges) {
        let mut called = match calls.get(&n) {
            Some(Callee::Function(f)) => m.functions.get(*f).map(|f| f.value),
            Some(Callee::Alias(a)) => m.aliases.get(*a).map(|a| a.value),
            Some(Callee::Global(g)) => m.globals.get(*g).map(|g| g.value),
            _ => None,
        };
        let values = body.operands_of(i).iter().filter_map(|o| match o {
            Operand::Value(v) => Some(*v),
            _ => None,
        });
        // (The callee is an operand too; one that is also an argument is
        // twice.)
        let values: Vec<u32> = values
            .filter(|v| match called {
                Some(c) if c == *v => {
                    called = None;
                    add(range.start, c, true);
                    false
                }
                _ => true,
            })
            .collect();
        for v in reached(m, Some(body), values) {
            add(range.start, v, false);
        }
    }
    out
}
