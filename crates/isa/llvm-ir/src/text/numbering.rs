//! Metadata nodes' numbers (`!N`): LLVM numbers them as it first meets them,
//! from the variables' attachments, the named metadata, and the functions'
//! attachments, debug records, and instructions, each node before the ones
//! it refers to.

use alloc::vec::Vec;
use std::collections::{HashMap, HashSet};

use turbonop_llvm_bitcode::bitstream::low32;
use turbonop_llvm_bitcode::tables::*;
use turbonop_llvm_module::{
    AliasKind, FunctionBody, FunctionRecords, Metadata, MetadataNode, Module, Operand,
};

use super::ModuleText;
use super::metadata::node_operands;
use super::types::is_intrinsic;

/// A source location, as a `METADATA_LOCATION` record has it.
type Location = [u64; 9];

/// A function's instructions' source locations. `DEBUG_LOC` records give
/// them without nodes; LLVM makes a node of each, one for all the same, or
/// uses the one the metadata has.
#[derive(Clone, Debug, Default)]
pub(super) struct Locations {
    /// Each instruction's, by metadata ID.
    of: HashMap<u32, u32>,
    /// The locations without nodes in the file: their IDs follow the
    /// function's metadata's.
    made: Vec<Location>,
    /// The first made one's ID.
    first: u32,
}

impl Locations {
    /// Instruction `i`'s location's metadata ID.
    pub(super) fn of_instruction(&self, i: u32) -> Option<u32> {
        self.of.get(&i).copied()
    }

    fn new(
        module: &Metadata<'_>,
        shared: &HashMap<Location, u32>,
        body: &FunctionBody<'_>,
        records: &FunctionRecords,
    ) -> Self {
        let first_local = low32(module.nodes.len() as u64);
        let first = first_local.saturating_add(low32(body.metadata.len() as u64));
        let mut known = uniqued_locations(&body.metadata, first_local);
        let mut l = Self {
            of: HashMap::new(),
            made: Vec::new(),
            first,
        };
        let mut last = None;
        let mut instruction = None;
        for r in &records.records {
            if r.instruction.is_some() {
                instruction = r.instruction;
                continue;
            }
            let id = match r.code {
                FUNC_CODE_DEBUG_LOC => {
                    let ops = records.ops(r);
                    let at = |i: usize| ops.get(i).copied().unwrap_or(0);
                    // [line, column, scope + 1, inlined at + 1, implicit,
                    // atom group, atom rank, layers + 1]
                    let Some(scope) = at(2).checked_sub(1) else {
                        continue;
                    };
                    let location: Location =
                        [0, at(0), at(1), scope, at(3), at(4), at(5), at(6), at(7)];
                    let id = shared.get(&location).copied().unwrap_or_else(|| {
                        *known.entry(location).or_insert_with(|| {
                            l.made.push(location);
                            first.saturating_add(low32(l.made.len() as u64 - 1))
                        })
                    });
                    last = Some(id);
                    id
                }
                FUNC_CODE_DEBUG_LOC_AGAIN => match last {
                    Some(id) => id,
                    None => continue,
                },
                _ => continue,
            };
            if let Some(i) = instruction {
                l.of.insert(i, id);
            }
        }
        l
    }

    /// The made location with metadata ID `id`.
    fn get(&self, id: u32) -> Option<&Location> {
        self.made.get(id.checked_sub(self.first)? as usize)
    }
}

/// The locations of `nodes` that aren't distinct, whose first has ID `first`.
fn uniqued_locations(nodes: &[MetadataNode<'_>], first: u32) -> HashMap<Location, u32> {
    let mut out = HashMap::new();
    for (i, n) in nodes.iter().enumerate() {
        if let MetadataNode::Node {
            code: METADATA_LOCATION,
            ops,
        } = n
            && ops.first() == Some(&0)
        {
            let location = core::array::from_fn(|i| ops.get(i).copied().unwrap_or(0));
            out.entry(location)
                .or_insert(first.saturating_add(low32(i as u64)));
        }
    }
    out
}

/// A node: the module's, or a body's and its ID there.
type Node = (Option<usize>, u32);

/// Every node a module's text has, numbered.
#[derive(Clone, Debug, Default)]
pub(super) struct Numbering {
    numbers: HashMap<Node, u32>,
    /// The nodes, in the order of their numbers.
    pub(super) order: Vec<Node>,
    /// The numbers of functions' locations that others' can be the same as.
    of_all: HashMap<Location, u32>,
    /// Each body's instructions' locations.
    locations: Vec<Locations>,
    /// How many nodes the module's own metadata has: the IDs after are
    /// functions'.
    shared: usize,
}

impl Numbering {
    pub(super) fn new(text: &ModuleText<'_, '_>) -> Self {
        let m = text.module;
        let shared = uniqued_locations(&m.metadata.nodes, 0);
        let mut n = Self {
            shared: m.metadata.nodes.len(),
            ..Self::default()
        };
        let global = |v: u32| {
            let i = text.global_attachments.get(&v);
            let all = i.and_then(|&i| m.metadata.global_attachments.get(i));
            all.map_or_else(Vec::new, |a| by_kind(&a.1))
        };
        for g in &m.globals {
            n.visit_all(m, None, &global(g.value));
        }
        for a in m.aliases.iter().filter(|a| a.kind == AliasKind::IFunc) {
            n.visit_all(m, None, &global(a.value));
        }
        for (_, nodes) in &m.metadata.named {
            n.visit_all(m, None, nodes);
        }
        n.locations = alloc::vec![Locations::default(); m.bodies.len()];
        for f in &m.functions {
            let Some((index, body)) = f.body.and_then(|b| Some((b, m.bodies.get(b)?))) else {
                n.visit_all(m, None, &global(f.value));
                continue;
            };
            let records = m.function_records(text.stream, body);
            n.locations[index] = Locations::new(&m.metadata, &shared, body, &records);
            n.function(m, index, body, &records);
        }
        n
    }

    /// Body `index`'s instructions' locations.
    pub(super) fn locations(&self, index: usize) -> Option<&Locations> {
        self.locations.get(index)
    }

    /// The number of metadata `id`, in body `body` or the module.
    pub(super) fn number(&self, body: Option<usize>, id: u32) -> Option<u32> {
        self.numbers.get(&self.key(body, id)).copied()
    }

    fn key(&self, body: Option<usize>, id: u32) -> Node {
        (body.filter(|_| id as usize >= self.shared), id)
    }

    /// Node `node`'s record: its code and fields.
    pub(super) fn record<'a>(
        &'a self,
        m: &'a Module<'_>,
        (body, id): Node,
    ) -> Option<(u32, &'a [u64])> {
        let node = match (id as usize).checked_sub(self.shared) {
            None => m.metadata.get(id),
            Some(i) => m.bodies.get(body?)?.metadata.get(i),
        };
        match node {
            Some(MetadataNode::Node { code, ops }) => Some((*code, ops)),
            Some(_) => None,
            None => Some((
                METADATA_LOCATION,
                self.locations.get(body?)?.get(id)?.as_slice(),
            )),
        }
    }

    /// The location a function's node `key` is, if another function's can be
    /// the same: it isn't distinct, and names only the module's nodes.
    fn location_of_all(&self, key: Node, code: u32, ops: &[u64]) -> Option<Location> {
        key.0.filter(|_| code == METADATA_LOCATION)?;
        let location: Location = core::array::from_fn(|i| ops.get(i).copied().unwrap_or(0));
        let shared = self.shared as u64;
        // (Its scope's ID, and one more than that of where it's inlined.)
        let is_shared = location[0] == 0 && location[3] < shared && location[4] <= shared;
        is_shared.then_some(location)
    }

    fn visit_all(&mut self, m: &Module<'_>, body: Option<usize>, nodes: &[u32]) {
        for &id in nodes {
            self.visit(m, body, id);
        }
    }

    /// Numbers node `id`, and those it refers to that have no number yet.
    fn visit(&mut self, m: &Module<'_>, body: Option<usize>, id: u32) {
        let mut stack = alloc::vec![id];
        while let Some(id) = stack.pop() {
            let key = self.key(body, id);
            if self.numbers.contains_key(&key) {
                continue;
            }
            // (Strings, values, and what's written in place have none.)
            let Some((code, ops)) = self.record(m, key) else {
                continue;
            };
            if matches!(code, METADATA_EXPRESSION | METADATA_ARG_LIST) {
                continue;
            }
            let next = low32(self.order.len() as u64);
            // One location in two functions is one node.
            let location = self.location_of_all(key, code, ops);
            let operands = node_operands(code, ops);
            if let Some(location) = location {
                let number = *self.of_all.entry(location).or_insert(next);
                if number != next {
                    self.numbers.insert(key, number);
                    continue;
                }
            }
            stack.extend(operands.into_iter().rev());
            self.numbers.insert(key, next);
            self.order.push(key);
        }
    }

    fn function(
        &mut self,
        m: &Module<'_>,
        index: usize,
        body: &FunctionBody<'_>,
        records: &FunctionRecords,
    ) {
        let scope = Some(index);
        self.visit_all(m, scope, &by_kind(&body.attachments));
        let mut attachments: HashMap<u32, Vec<(u32, u32)>> = HashMap::new();
        for (i, kind, node) in &body.instruction_attachments {
            attachments.entry(*i).or_default().push((*kind, *node));
        }
        let intrinsics: HashSet<u32> = body
            .calls
            .iter()
            .filter(|c| {
                matches!(c.callee, turbonop_llvm_module::Callee::Function(f)
                    if m.functions.get(f).is_some_and(|f| is_intrinsic(m, f.value)))
            })
            .map(|c| c.instruction)
            .collect();
        // Each instruction's debug records, before it, are written after it.
        let mut pending: Option<u32> = None;
        let finish = |n: &mut Self, pending: &mut Option<u32>| {
            let Some(i) = pending.take() else { return };
            if intrinsics.contains(&i)
                && let Some(instruction) = body.instructions.get(i as usize)
            {
                for o in body.operands_of(instruction) {
                    if let Operand::Metadata(id) = o {
                        n.visit(m, scope, *id);
                    }
                }
            }
            if let Some(l) = n.locations.get(index).and_then(|l| l.of_instruction(i)) {
                n.visit(m, scope, l);
            }
            if let Some(a) = attachments.get(&i) {
                n.visit_all(m, scope, &by_kind(a));
            }
        };
        for r in &records.records {
            if r.instruction.is_some() {
                finish(self, &mut pending);
                pending = r.instruction;
                continue;
            }
            let ops = records.ops(r);
            let at = |i: usize| low32(ops.get(i).copied().unwrap_or(0));
            let nodes: Vec<u32> = match r.code {
                FUNC_CODE_DEBUG_RECORD_LABEL => alloc::vec![at(1), at(0)],
                FUNC_CODE_DEBUG_RECORD_VALUE_SIMPLE => alloc::vec![at(1), at(0)],
                FUNC_CODE_DEBUG_RECORD_ASSIGN => {
                    alloc::vec![at(3), at(1), at(4), at(6), at(0)]
                }
                FUNC_CODE_DEBUG_RECORD_VALUE
                | FUNC_CODE_DEBUG_RECORD_DECLARE
                | FUNC_CODE_DEBUG_RECORD_DECLARE_VALUE => alloc::vec![at(3), at(1), at(0)],
                _ => continue,
            };
            self.visit_all(m, scope, &nodes);
        }
        finish(self, &mut pending);
    }
}

/// Attachments' nodes, in the order of their kinds.
fn by_kind(attachments: &[(u32, u32)]) -> Vec<u32> {
    let mut sorted = attachments.to_vec();
    sorted.sort_by_key(|(kind, _)| *kind);
    sorted.into_iter().map(|(_, node)| node).collect()
}
