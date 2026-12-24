//! Types, and the module's identified structures in the order LLVM lists
//! them.

use alloc::vec::Vec;
use std::collections::HashSet;

use turbonop_llvm_bitcode::bitstream::low32;
use turbonop_llvm_bitcode::tables::*;
use turbonop_llvm_module::types::llvm_name;
use turbonop_llvm_module::{
    AliasKind, Attribute, Constant, ConstantKind, FunctionBody, FunctionRecords, MetadataNode,
    Module, Opcode, Operand, Record, Type, ValueRef,
};

use super::instruction::Details;
use super::metadata::node_operands;
use super::{ModuleText, Writer};

impl<'t> Writer<'t, '_, '_> {
    /// Type `id` (of the module's types, or the body's).
    pub(super) fn find_type(&self, id: u32) -> Option<&'t Type> {
        let module = self.module();
        match (id as usize).checked_sub(module.types.len()) {
            None => module.types.get(id),
            Some(i) => self.body?.extra_types.get(i),
        }
    }

    /// Whether `a` and `b` are one type.
    pub(super) fn same_type(&self, a: Option<u32>, b: Option<u32>) -> bool {
        a == b
            || match (a, b) {
                (Some(a), Some(b)) => self.find_type(a) == self.find_type(b),
                _ => false,
            }
    }

    /// Writes type `id`.
    pub(super) fn ty(&mut self, id: u32) {
        self.deeper(|w| w.write_type(id));
    }

    fn write_type(&mut self, id: u32) {
        let Some(t) = self.find_type(id) else {
            self.out.format(format_args!("<type {id}>"));
            return;
        };
        match t {
            Type::Function {
                vararg,
                ret,
                params,
            } => {
                self.ty(*ret);
                self.out.push(" (");
                self.list(params, ", ", |w, p| w.ty(*p));
                if *vararg {
                    self.out
                        .push(if params.is_empty() { "..." } else { ", ..." });
                }
                self.out.push(")");
            }
            Type::Struct {
                name: Some(name), ..
            } if !name.is_empty() => {
                self.out.push(&llvm_name('%', name));
            }
            Type::Struct { name: Some(_), .. } => {
                match self.text.structure_numbers.get(&id) {
                    Some(n) => self.out.format(format_args!("%{n}")),
                    // Found nowhere LLVM looks for one.
                    None => self.out.push("%\"type 0x0\""),
                }
            }
            Type::Struct { .. } => self.structure_body(t),
            Type::Array { len, element } => {
                self.out.format(format_args!("[{len} x "));
                self.ty(*element);
                self.out.push("]");
            }
            Type::Vector {
                len,
                element,
                scalable,
            } => {
                let vscale = if *scalable { "vscale x " } else { "" };
                self.out.format(format_args!("<{vscale}{len} x "));
                self.ty(*element);
                self.out.push(">");
            }
            Type::Target { name, types, ints } => {
                self.out.push("target(\"");
                self.out.escaped(name);
                self.out.push("\"");
                for t in types {
                    self.out.push(", ");
                    self.ty(*t);
                }
                for i in ints {
                    self.out.format(format_args!(", {i}"));
                }
                self.out.push(")");
            }
            Type::Pointer {
                pointee: Some(pointee),
                address_space,
            } => {
                self.ty(*pointee);
                if *address_space != 0 {
                    self.out.format(format_args!(" addrspace({address_space})"));
                }
                self.out.push("*");
            }
            // The rest contain no other.
            _ => {
                let name = match self.body {
                    Some(body) if id as usize >= self.module().types.len() => {
                        body.type_name(self.module(), id)
                    }
                    _ => self.module().types.name(id),
                };
                self.out.push(&name);
            }
        }
    }

    /// `{ i32, ptr }`: a structure's elements, or `opaque`.
    pub(super) fn structure_body(&mut self, t: &Type) {
        let Type::Struct {
            packed,
            elements,
            opaque,
            ..
        } = t
        else {
            return;
        };
        if *opaque {
            self.out.push("opaque");
            return;
        }
        if *packed {
            self.out.push("<");
        }
        if elements.is_empty() {
            self.out.push("{}");
        } else {
            self.out.push("{ ");
            self.list(elements, ", ", |w, e| w.ty(*e));
            self.out.push(" }");
        }
        if *packed {
            self.out.push(">");
        }
    }
}

/// Finds the identified structures a module uses, in LLVM's order
/// (`TypeFinder`).
struct Finder<'a, 'd> {
    module: &'a Module<'d>,
    /// The bitstream, to read functions' debug records of.
    stream: Option<&'a [u8]>,
    types: HashSet<u32>,
    /// Constants met: the body (none for the module's), and value ID.
    constants: HashSet<(Option<usize>, u32)>,
    nodes: HashSet<(Option<usize>, u32)>,
    attributes: HashSet<u64>,
    found: Vec<u32>,
}

impl ModuleText<'_, '_> {
    /// Finds and numbers the structures.
    /// Finds [`structures`](ModuleText::structures); those only debug
    /// records name too, if `with_records`, which takes reading them.
    pub(super) fn find_structures(&mut self, with_records: bool) {
        let mut f = Finder {
            stream: with_records.then_some(self.stream),
            module: self.module,
            types: HashSet::new(),
            constants: HashSet::new(),
            nodes: HashSet::new(),
            attributes: HashSet::new(),
            found: Vec::new(),
        };
        f.module();
        let is_unnamed = |id: &u32| matches!(self.module.types.get(*id), Some(Type::Struct { name: Some(n), .. }) if n.is_empty());
        let (unnamed, named): (Vec<u32>, Vec<u32>) = f.found.iter().partition(|&id| is_unnamed(id));
        self.structure_numbers = unnamed.iter().copied().zip(0..).collect();
        self.structures = unnamed;
        self.structures.extend(named);
    }

    /// How many of [`structures`](ModuleText::structures) are unnamed.
    pub(super) fn unnamed_structures(&self) -> usize {
        self.structure_numbers.len()
    }
}

impl Finder<'_, '_> {
    fn module(&mut self) {
        let m = self.module;
        for g in &m.globals {
            self.ty(None, g.value_type);
            if let Some(v) = g.initializer {
                self.value(None, v);
            }
        }
        for a in m.aliases.iter().filter(|a| a.kind == AliasKind::Alias) {
            self.ty(None, a.value_type);
            self.value(None, a.target);
        }
        for a in m.aliases.iter().filter(|a| a.kind == AliasKind::IFunc) {
            self.ty(None, a.value_type);
        }
        for f in &m.functions {
            self.ty(None, f.function_type);
            self.attribute_list(f.attributes);
            for v in [f.personality, f.prefix, f.prologue].into_iter().flatten() {
                self.value(None, v);
            }
            if let Some(b) = f.body {
                self.body(b);
            }
        }
        for (_, nodes) in &m.metadata.named {
            for n in nodes {
                self.node(None, *n);
            }
        }
    }

    fn body(&mut self, index: usize) {
        let m = self.module;
        let Some(body) = m.bodies.get(index) else {
            return;
        };
        let scope = Some(index);
        let calls = body.calls.iter().map(|c| (c.instruction, c));
        let calls: std::collections::HashMap<_, _> = calls.collect();
        let mut attachments: std::collections::HashMap<u32, Vec<u32>> =
            std::collections::HashMap::new();
        for (i, _, node) in &body.instruction_attachments {
            attachments.entry(*i).or_default().push(*node);
        }
        let records = self.stream.map(|s| m.function_records(s, body));
        let records = records.unwrap_or_default();
        let details = Details::new(m, body, &records);
        for (index, i) in (0u32..).zip(&body.instructions) {
            if let Some(t) = i.ty {
                self.ty(scope, t);
            }
            let mut operands: Vec<Operand> = body.operands_of(i).to_vec();
            match i.opcode {
                Opcode::Store => operands.reverse(),
                Opcode::Call | Opcode::Invoke | Opcode::CallBr => {
                    // The callee is LLVM's last operand.
                    if let Some(at) = operands.iter().position(|o| matches!(o, Operand::Value(_))) {
                        let callee = operands.remove(at);
                        operands.push(callee);
                    }
                }
                _ => {}
            }
            for o in operands {
                match o {
                    Operand::Value(v) => self.value(scope, v),
                    Operand::Metadata(n) => self.metadata(scope, n),
                    Operand::Block(_) => {}
                }
            }
            if let Some(t) = i.named_type {
                self.ty(scope, t);
            }
            if let Some(c) = calls.get(&index) {
                self.attribute_list(c.attributes);
            }
            for node in attachments.get(&index).into_iter().flatten() {
                self.node(scope, *node);
            }
            for r in details.debug_records(index) {
                self.debug_record(scope, &records, r);
            }
        }
    }

    /// The values debug record `r` says a variable is in.
    fn debug_record(&mut self, scope: Option<usize>, records: &FunctionRecords, r: &Record) {
        let ops = records.ops(r);
        let at = |i: usize| low32(ops.get(i).copied().unwrap_or(0));
        match r.code {
            FUNC_CODE_DEBUG_RECORD_LABEL => {}
            FUNC_CODE_DEBUG_RECORD_VALUE_SIMPLE => {
                let v = if self.module.version >= 1 {
                    r.next.wrapping_sub(at(3))
                } else {
                    at(3)
                };
                self.value(scope, v);
            }
            FUNC_CODE_DEBUG_RECORD_ASSIGN => {
                self.location(scope, at(3));
                self.location(scope, at(6));
            }
            _ => self.location(scope, at(3)),
        }
    }

    /// The value metadata `id` is, or the values it lists.
    fn location(&mut self, scope: Option<usize>, id: u32) {
        let m = self.module;
        let node = match (id as usize).checked_sub(m.metadata.nodes.len()) {
            None => m.metadata.get(id),
            Some(i) => self.body_of(scope).and_then(|b| b.metadata.get(i)),
        };
        match node {
            Some(MetadataNode::Value { value, .. }) => self.value(scope, *value),
            Some(MetadataNode::Node { code, ops }) if *code == METADATA_ARG_LIST => {
                for id in ops.clone() {
                    self.metadata(scope, low32(id));
                }
            }
            _ => {}
        }
    }

    fn body_of(&self, scope: Option<usize>) -> Option<&FunctionBody<'_>> {
        self.module.bodies.get(scope?)
    }

    fn ty(&mut self, scope: Option<usize>, id: u32) {
        let m = self.module;
        // (A type the reader made, of the module's, isn't one of them.)
        let mut made = HashSet::new();
        let mut is_new = |types: &mut HashSet<u32>, id: u32| {
            if (id as usize) < m.types.len() {
                types.insert(id)
            } else {
                made.insert(id)
            }
        };
        let mut stack = Vec::new();
        if is_new(&mut self.types, id) {
            stack.push(id);
        }
        let mut within = Vec::new();
        while let Some(id) = stack.pop() {
            let t = match (id as usize).checked_sub(m.types.len()) {
                None => m.types.get(id),
                Some(i) => scope
                    .and_then(|s| m.bodies.get(s))
                    .and_then(|b| b.extra_types.get(i)),
            };
            let Some(t) = t else { continue };
            if matches!(t, Type::Struct { name: Some(_), .. }) {
                self.found.push(id);
            }
            contained(t, |e| within.push(e));
            // (A type it contains more than once is in its last place.)
            while let Some(e) = within.pop() {
                if is_new(&mut self.types, e) {
                    stack.push(e);
                }
            }
        }
    }

    fn constant(&self, scope: Option<usize>, v: u32) -> Option<(Option<usize>, &Constant)> {
        if (v as usize) < self.module.value_types.len() {
            return Some((None, self.module.constant(v)?));
        }
        Some((scope, self.body_of(scope)?.constant(v)?))
    }

    fn value(&mut self, scope: Option<usize>, v: u32) {
        let mut stack = alloc::vec![v];
        while let Some(v) = stack.pop() {
            let Some((at, c)) = self.constant(scope, v) else {
                continue;
            };
            if matches!(c.kind, ConstantKind::InlineAsm { .. }) {
                continue;
            }
            let (ty, operands) = (c.ty, c.operands());
            let source = match c.kind {
                ConstantKind::GetElementPtr { source_type, .. } => source_type,
                _ => None,
            };
            if !self.constants.insert((at, v)) {
                continue;
            }
            self.ty(scope, ty);
            if let Some(t) = source {
                self.ty(scope, t);
            }
            stack.extend(operands.into_iter().rev());
        }
    }

    fn metadata(&mut self, scope: Option<usize>, id: u32) {
        let m = self.module;
        let node = match (id as usize).checked_sub(m.metadata.nodes.len()) {
            None => m.metadata.get(id),
            Some(i) => scope
                .and_then(|s| m.bodies.get(s))
                .and_then(|b| b.metadata.get(i)),
        };
        match node {
            Some(MetadataNode::Value { value, .. }) => self.value(scope, *value),
            Some(MetadataNode::Node { .. }) => self.node(scope, id),
            _ => {}
        }
    }

    fn node(&mut self, scope: Option<usize>, id: u32) {
        let m = self.module;
        let mut stack = alloc::vec![id];
        while let Some(id) = stack.pop() {
            let local = (id as usize).checked_sub(m.metadata.nodes.len());
            let node = match local {
                None => m.metadata.get(id),
                Some(i) => scope
                    .and_then(|s| m.bodies.get(s))
                    .and_then(|b| b.metadata.get(i)),
            };
            match node {
                Some(MetadataNode::Value { value, .. }) => self.value(scope, *value),
                Some(MetadataNode::Node { code, ops }) => {
                    if !self.nodes.insert((local.and(scope), id)) {
                        continue;
                    }
                    stack.extend(node_operands(*code, ops).into_iter().rev());
                }
                _ => {}
            }
        }
    }

    fn attribute_list(&mut self, list: u64) {
        if list == 0 || !self.attributes.insert(list) {
            return;
        }
        let m = self.module;
        for group in m.attribute_list(list) {
            for a in &group.attributes {
                if let Attribute::Type(_, Some(t)) = a {
                    self.ty(None, *t);
                }
            }
        }
    }
}

/// Calls `f` with each type `t` contains, in order.
fn contained(t: &Type, mut f: impl FnMut(u32)) {
    match t {
        Type::Function { ret, params, .. } => {
            f(*ret);
            params.iter().for_each(|p| f(*p));
        }
        Type::Struct { elements, .. } => elements.iter().for_each(|e| f(*e)),
        Type::Target { types, .. } => types.iter().for_each(|e| f(*e)),
        Type::Array { element, .. } | Type::Vector { element, .. } => f(*element),
        Type::Pointer {
            pointee: Some(p), ..
        } => f(*p),
        _ => {}
    }
}

/// Whether value `v` is a function named `llvm.*`.
pub(super) fn is_intrinsic(m: &Module<'_>, v: u32) -> bool {
    matches!(m.value(v), Some(ValueRef::Function(f))
        if m.functions.get(f).is_some_and(|f| f.name.starts_with(b"llvm.")))
}
