//! The parameters and locals of a function, by what its debug records say
//! (`#dbg_declare`, `#dbg_value`): which of the function's values, or the
//! memory at one, each is.
//!
//! A declared variable is in memory for the whole function. Another is a
//! value from its record on, until the next record of it. Which record
//! holds in a later block depends on the way there: so a value is said of
//! the rest of its block only, but where the variable has no other record
//! and this one is in the function's first block, which every way is
//! through.

use turbonop_hash::Map as HashMap;
use turbonop_llvm_bitcode::tables::{METADATA_EXPRESSION, METADATA_LOCAL_VAR, METADATA_LOCATION};
use turbonop_llvm_module::{
    DebugRecord, DebugRecordKind, DebugValue, FunctionBody, Local, MetadataNode, MetadataView,
};

use super::{BitcodeInfo, text};
use crate::{FunctionVariables, Place, VarRange, Variable};

/// DWARF's operations that say where a value is, as LLVM's expressions have
/// them.
mod operation {
    pub const DEREF: u64 = 0x06;
    pub const PLUS_UCONST: u64 = 0x23;
    /// `DW_OP_LLVM_fragment`: which bits of the variable it is.
    pub const FRAGMENT: u64 = 0x1000;
}

/// What an expression makes of a value.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct Expression {
    /// What is added to it.
    offset: i32,
    /// Whether the variable is in memory there.
    is_address: bool,
    /// The bits of the variable it is: the first, and how many.
    fragment: Option<(u64, u64)>,
}

impl Expression {
    /// `elements`, if they are of a kind that is told here.
    fn read(elements: &[u64]) -> Option<Self> {
        let mut out = Self::default();
        let mut rest = elements;
        loop {
            rest = match *rest {
                [] => return Some(out),
                [operation::PLUS_UCONST, by, ref rest @ ..] if !out.is_address => {
                    out.offset = out.offset.checked_add(i32::try_from(by).ok()?)?;
                    rest
                }
                [operation::DEREF, ref rest @ ..] if !out.is_address => {
                    out.is_address = true;
                    rest
                }
                [operation::FRAGMENT, start, size] => {
                    out.fragment = Some((start, size));
                    &[]
                }
                _ => return None,
            };
        }
    }
}

/// A record, looked up.
struct Said<'a> {
    record: &'a DebugRecord,
    expression: Option<Expression>,
}

impl Said<'_> {
    /// Whether what it says takes the place of what `earlier` did, or of
    /// part of it.
    fn replaces(&self, earlier: &Self) -> bool {
        let fragment = |s: &Self| s.expression.and_then(|e| e.fragment);
        match (fragment(self), fragment(earlier)) {
            (Some((a, a_size)), Some((b, b_size))) => {
                a < b.saturating_add(b_size) && b < a.saturating_add(a_size)
            }
            _ => true,
        }
    }
}

/// The value a record names, if it is one the function has a name for: an
/// argument, or an instruction's result.
fn named<'a>(
    body: &FunctionBody<'_>,
    view: &MetadataView<'_, '_>,
    names: &'a [String],
    record: &DebugRecord,
) -> Option<&'a str> {
    let value = match record.value? {
        DebugValue::Value(v) => v,
        DebugValue::Metadata(id) => match view.get(id)? {
            MetadataNode::Value { value, .. } => *value,
            _ => return None,
        },
    };
    let i = value.checked_sub(body.first_local)? as usize;
    match body.locals.get(i)? {
        Local::Argument(_) | Local::Instruction(_) => names.get(i).map(String::as_str),
        Local::Constant(_) => None,
    }
}

/// The variables of the function at `addr`.
pub(super) fn variables(info: &BitcodeInfo<'_>, addr: u64) -> Option<FunctionVariables> {
    let object = info.object_at(addr)?;
    let (m, body) = info.body(object)?;
    let end = object.addr.saturating_add(object.size);
    let ranges = info.instruction_ranges(object, body);
    let names = body.local_names().values;
    let view = body.metadata(m);
    // Each variable, with where it was inlined, in order of first record.
    let mut of: HashMap<(u32, Option<u32>), usize> = HashMap::default();
    let mut all: Vec<(u32, Option<u32>, Vec<Said<'_>>)> = Vec::new();
    for record in &body.debug_records {
        if record.kind == DebugRecordKind::Label {
            continue;
        }
        let inlined_at = match view.node(record.location) {
            // [distinct, line, column, scope, where it was inlined + 1]
            Some((METADATA_LOCATION, ops)) => super::scopes::reference(ops, 4),
            _ => None,
        };
        let at = *of.entry((record.variable, inlined_at)).or_insert_with(|| {
            all.push((record.variable, inlined_at, Vec::new()));
            all.len() - 1
        });
        let expression = match view.node(record.expression) {
            Some((METADATA_EXPRESSION, ops)) => Expression::read(ops.get(1..).unwrap_or(&[])),
            _ => None,
        };
        all[at].2.push(Said { record, expression });
    }
    let block_of = |r: &DebugRecord| Some(body.instructions.get(r.instruction as usize)?.block);
    let mut out: Vec<(u64, Variable)> = Vec::new();
    for (id, inlined_at, records) in &all {
        let Some(node) = info.local_metadata(object, *id) else {
            continue;
        };
        if node.code != METADATA_LOCAL_VAR {
            continue;
        }
        // (Old records have a tag before the rest.)
        let tag = usize::from(node.op(0) & 2 == 0 && node.ops.len() > 8);
        let mut places = Vec::new();
        for (i, said) in records.iter().enumerate() {
            let start = ranges.get(said.record.instruction as usize)?.start;
            let (Some(value), Some(e)) = (named(body, &view, &names, said.record), said.expression)
            else {
                continue;
            };
            let is_declared = said.record.kind == DebugRecordKind::Declare;
            let is_whole = is_declared || said.record.kind == DebugRecordKind::DeclareValue;
            let place = match (is_declared, e.is_address, e.fragment) {
                (true, false, None) | (false, true, None) => Place::AtValue {
                    value: value.to_string(),
                    offset: e.offset,
                },
                (false, false, None) if e.offset == 0 => Place::Value {
                    value: value.to_string(),
                    field: None,
                },
                (false, false, Some((bit, _))) if e.offset == 0 && bit % 8 == 0 => Place::Value {
                    value: value.to_string(),
                    field: Some(u32::try_from(bit / 8).ok()?),
                },
                // (A sum, a part of a byte, or an address in memory.)
                _ => continue,
            };
            let block = block_of(said.record);
            let until = if is_whole || (records.len() == 1 && block == Some(0)) {
                end
            } else {
                let next = records[i + 1..].iter();
                let mut next = next.take_while(|n| block_of(n.record) == block);
                let next = next
                    .find(|n| n.replaces(said))
                    .map(|n| n.record.instruction);
                // (A block's instructions are side by side.)
                let of_block = body.instructions[said.record.instruction as usize..]
                    .iter()
                    .take_while(|i| Some(i.block) == block);
                let after = said.record.instruction as usize + of_block.count();
                match next {
                    Some(n) => ranges.get(n as usize)?.start,
                    None => ranges.get(after).map_or(end, |r| r.start),
                }
            };
            let start = if is_whole { object.addr } else { start };
            if start < until {
                places.push(VarRange {
                    start,
                    end: until,
                    gaps: Vec::new(),
                    place,
                });
            }
        }
        let argument = node.op(6 + tag);
        out.push((
            if argument == 0 { u64::MAX } else { argument },
            Variable {
                name: text(node.string(2 + tag)),
                type_index: node.ty(5 + tag).0,
                type_name: None,
                param: argument != 0,
                inlined: inlined_at.is_some(),
                ranges: places,
            },
        ));
    }
    // (The function's own first, its parameters in order.)
    out.sort_by_key(|(argument, v)| (v.inlined, *argument));
    Some(FunctionVariables {
        start: object.addr,
        end,
        variables: out.into_iter().map(|(_, v)| v).collect(),
        ..FunctionVariables::default()
    })
}
