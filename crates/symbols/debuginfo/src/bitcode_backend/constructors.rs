//! What a module has run before `main`, or when a library of it is loaded:
//! `@llvm.global_ctors`.

use turbonop_llvm_module::{ConstantKind, Module, ValueRef};

use super::{BitcodeInfo, Object};

/// A function a module has run.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Constructor<'a> {
    /// Those of lower ones run first.
    pub priority: u32,
    /// The function.
    pub function: &'a Object,
}

/// How many casts are looked through for the function an entry names. (Old
/// bitcode has them, one or two.)
const CASTS: usize = 8;

impl BitcodeInfo<'_> {
    /// The functions the modules' `@llvm.global_ctors` list, by priority.
    /// (LLVM leaves the order of those of one priority open: here it is the
    /// list's.)
    pub fn constructors(&self) -> Vec<Constructor<'_>> {
        let mut out = Vec::new();
        for (module, m) in (0u32..).zip(&self.bitcode().modules) {
            for &entry in entries(m) {
                let Some((priority, function)) = constructor(m, entry) else {
                    continue;
                };
                if let Some(function) = self.object(module, function) {
                    out.push(Constructor { priority, function });
                }
            }
        }
        out.sort_by_key(|c| c.priority);
        out
    }
}

/// The value IDs of the list's entries.
fn entries<'a>(m: &'a Module<'_>) -> &'a [u32] {
    let list = m.globals.iter().find(|g| *g.name == *b"llvm.global_ctors");
    let list = list.and_then(|g| m.constant(g.initializer?));
    match list.map(|c| &c.kind) {
        Some(ConstantKind::Aggregate(entries)) => entries,
        _ => &[],
    }
}

/// An entry's priority, and its function's value ID. (`{ i32, ptr, ptr }`,
/// whose last names data it runs only with; older bitcode may not have it.)
fn constructor(m: &Module<'_>, entry: u32) -> Option<(u32, u32)> {
    let ConstantKind::Aggregate(fields) = &m.constant(entry)?.kind else {
        return None;
    };
    let priority = match m.constant(*fields.first()?)?.kind {
        ConstantKind::Null => 0,
        ConstantKind::Integer(n) => u32::try_from(n & 0xFFFF_FFFF).ok()?,
        _ => return None,
    };
    let mut function = *fields.get(1)?;
    for _ in 0..CASTS {
        match m.value(function)? {
            ValueRef::Constant(_) => match m.constant(function)?.kind {
                ConstantKind::Cast { operand, .. } => function = operand,
                _ => return None,
            },
            _ => return Some((priority, function)),
        }
    }
    None
}
