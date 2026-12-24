//! Metadata: attachments, metadata used as values, debug records, and
//! nodes.

use alloc::vec::Vec;

use turbonop_llvm_bitcode::bitstream::low32;
use turbonop_llvm_bitcode::tables::*;
use turbonop_llvm_module::{ConstantKind, FunctionRecords, MetadataNode, Record};

use super::Writer;
use super::attribute::sign_rotated;
use super::debug_info::{CONVERT, Subprogram, operations};
use super::names;

/// A metadata reference (an ID plus one; 0 for null).
pub(super) fn reference(v: u64) -> Option<u32> {
    v.checked_sub(1).map(low32)
}

/// The metadata a node's record refers to, in the order of the node's
/// operands in LLVM, which its text's numbers follow. (Strings, whose order
/// nothing shows, may be left out.)
pub(super) fn node_operands(code: u32, ops: &[u64]) -> Vec<u32> {
    let at = |i: usize| ops.get(i).copied().unwrap_or(0);
    // The records' places, in order; what a place has is a reference.
    let places: &[usize] = match code {
        METADATA_NODE | METADATA_DISTINCT_NODE => {
            return ops.iter().filter_map(|&v| reference(v)).collect();
        }
        METADATA_LAYERLOCLIST => return ops.iter().skip(1).map(|&v| low32(v)).collect(),
        METADATA_LOCATION => {
            let rest = [reference(at(4)), reference(at(8))];
            return core::iter::once(low32(at(3)))
                .chain(rest.into_iter().flatten())
                .collect();
        }
        METADATA_LAYERLOC => return alloc::vec![low32(at(3))],
        METADATA_GENERIC_DEBUG => {
            return ops.iter().skip(4).filter_map(|&v| reference(v)).collect();
        }
        METADATA_SUBRANGE => match at(0) >> 1 {
            0 => &[],
            1 => &[1],
            _ => &[1, 2, 3, 4],
        },
        METADATA_GENERIC_SUBRANGE => &[1, 2, 3, 4],
        METADATA_BASIC_TYPE if at(0) & 2 != 0 => &[9, 11, 3],
        METADATA_BASIC_TYPE => &[9, 11],
        METADATA_FIXED_POINT_TYPE => return fixed_point_operands(ops),
        METADATA_STRING_TYPE => &[3, 4, 5, 9],
        METADATA_DERIVED_TYPE if at(0) & 2 != 0 => &[3, 5, 7, 9, 6, 11, 13],
        METADATA_DERIVED_TYPE => &[3, 5, 6, 11, 13],
        METADATA_SUBRANGE_TYPE if at(0) & 2 != 0 => &[2, 4, 5, 8, 9, 10, 11, 12],
        METADATA_SUBRANGE_TYPE => &[2, 4, 8, 9, 10, 11, 12],
        METADATA_COMPOSITE_TYPE if at(0) & 4 != 0 => {
            &[3, 5, 7, 9, 6, 11, 13, 14, 16, 17, 18, 19, 20, 21, 23, 25]
        }
        METADATA_COMPOSITE_TYPE => &[3, 5, 6, 11, 13, 14, 16, 17, 18, 19, 20, 21, 23, 25],
        METADATA_SUBROUTINE_TYPE => &[2],
        METADATA_COMPILE_UNIT => &[2, 9, 10, 12, 13, 15],
        METADATA_SUBPROGRAM => {
            let s = Subprogram::new(ops);
            return [
                s.file,
                s.scope,
                s.ty,
                s.unit,
                s.declaration,
                s.retained_nodes,
                s.containing_type,
                s.template_parameters,
                s.thrown_types,
                s.annotations,
            ]
            .into_iter()
            .flatten()
            .collect();
        }
        METADATA_LEXICAL_BLOCK | METADATA_LEXICAL_BLOCK_FILE => &[2, 1],
        METADATA_NAMESPACE => &[1],
        METADATA_COMMON_BLOCK => &[1, 2, 4],
        METADATA_MODULE if ops.len() >= 8 => &[1, 2],
        METADATA_MODULE => &[1],
        METADATA_TEMPLATE_TYPE => &[2],
        METADATA_TEMPLATE_VALUE if ops.len() == 6 => &[3, 5],
        METADATA_TEMPLATE_VALUE => &[3, 4],
        METADATA_GLOBAL_VAR if at(0) >> 1 >= 2 => &[1, 4, 6, 9, 10, 12],
        METADATA_GLOBAL_VAR => &[1, 4, 6, 10],
        METADATA_GLOBAL_VAR_EXPR => &[1, 2],
        METADATA_LOCAL_VAR => {
            let tag = local_variable_tag(ops);
            let annotations = if at(0) & 2 != 0 {
                reference(at(9))
            } else {
                None
            };
            return [1 + tag, 3 + tag, 5 + tag]
                .into_iter()
                .filter_map(|i| reference(at(i)))
                .chain(annotations)
                .collect();
        }
        METADATA_LABEL => &[1, 3],
        METADATA_OBJC_PROPERTY => &[2, 7],
        METADATA_PROPERTY => &[2, 4, 5],
        METADATA_IMPORTED_ENTITY if ops.len() >= 7 => &[2, 3, 6, 7],
        METADATA_IMPORTED_ENTITY => &[2, 3],
        METADATA_MACRO_FILE => &[3, 4],
        _ => &[],
    };
    places.iter().filter_map(|&i| reference(at(i))).collect()
}

/// A fixed-point type's file and scope are after its two wide integers.
fn fixed_point_operands(ops: &[u64]) -> Vec<u32> {
    let mut rest = ops.get(9..).unwrap_or(&[]);
    for _ in 0..2 {
        let _ = take_wide(&mut rest);
    }
    let size = ops
        .get(3)
        .filter(|_| ops.first().is_some_and(|v| v & 2 != 0));
    [rest.first(), rest.get(2), size]
        .into_iter()
        .flatten()
        .filter_map(|&v| reference(v))
        .collect()
}

/// A wide integer from the front of `ops`: its words and their count.
pub(super) fn take_wide(ops: &mut &[u64]) -> (u64, Vec<u64>) {
    let Some((&encoded, rest)) = ops.split_first() else {
        return (0, Vec::new());
    };
    let words = usize::try_from(encoded >> 32)
        .unwrap_or(usize::MAX)
        .min(rest.len());
    let (words, rest) = rest.split_at(words);
    *ops = rest;
    let words = words
        .iter()
        .map(|&w| sign_rotated(w).cast_unsigned())
        .collect();
    (encoded & 0xFFFF_FFFF, words)
}

/// How far along a local variable's fields are, for the tag old records have.
pub(super) fn local_variable_tag(ops: &[u64]) -> usize {
    let aligned = ops.first().is_some_and(|v| v & 2 != 0);
    usize::from(!aligned && ops.len() > 8)
}

/// How deep in one another nodes are written by what they are.
const MAX_NODE_DEPTH: u32 = 6;

impl<'t, 'd> Writer<'t, '_, 'd> {
    /// Metadata `id`: the module's, or the function's.
    pub(super) fn node(&self, id: u32) -> Option<&'t MetadataNode<'d>> {
        let module = &self.module().metadata;
        match (id as usize).checked_sub(module.nodes.len()) {
            None => module.get(id),
            Some(i) => self.body?.metadata.get(i),
        }
    }

    pub(super) fn string(&self, reference_to: u64) -> &'t [u8] {
        match reference(reference_to).and_then(|id| self.node(id)) {
            Some(MetadataNode::String(s)) => s,
            _ => &[],
        }
    }

    /// Global value `v`'s attachments: kind and node.
    pub(super) fn global_attachments(&self, v: u32) -> Vec<(u32, u32)> {
        let all = &self.module().metadata.global_attachments;
        let of = self.text.global_attachments.get(&v);
        of.and_then(|&i| all.get(i))
            .map_or_else(Vec::new, |a| a.1.clone())
    }

    /// Writes `!kind !N` for each attachment, by kind, `separator` before
    /// each. (A listing leaves debug information's out: it has lines.)
    pub(super) fn attachments(&mut self, attachments: &[(u32, u32)], separator: &str) {
        if self.text.by_name() {
            self.named_attachments(attachments);
            return;
        }
        let mut sorted = attachments.to_vec();
        if self.is_listing {
            sorted.retain(|(kind, _)| self.kind_name(*kind) != Some(b"dbg"));
        }
        sorted.sort_by_key(|(kind, _)| *kind);
        for (kind, node) in sorted {
            self.out.push(separator);
            self.kind(kind);
            self.out.push(" ");
            self.metadata_reference(node);
        }
    }

    /// The name of a kind of metadata.
    fn kind_name(&self, kind: u32) -> Option<&'t [u8]> {
        let kinds = &self.module().metadata.kinds;
        kinds
            .iter()
            .find(|(k, _)| *k == kind)
            .map(|(_, n)| n.as_slice())
    }

    /// Attachments by what they are, but for debug information and the
    /// identifiers that ThinLTO gives functions.
    pub(super) fn named_attachments(&mut self, attachments: &[(u32, u32)]) {
        let mut sorted = attachments.to_vec();
        sorted.retain(|(kind, _)| {
            !matches!(
                self.kind_name(*kind),
                Some(b"dbg" | b"DIAssignID" | b"guid")
            )
        });
        sorted.sort_by_key(|(kind, _)| *kind);
        for (kind, node) in sorted {
            self.out.push(", ");
            self.kind(kind);
            self.out.push(" ");
            self.metadata_reference(node);
        }
    }

    fn kind(&mut self, kind: u32) {
        match self.kind_name(kind) {
            Some(name) => {
                self.out.push("!");
                self.metadata_name(name);
            }
            None => self.out.format(format_args!("!<unknown kind #{kind}>")),
        }
    }

    /// A metadata kind's or named metadata's name.
    pub(super) fn metadata_name(&mut self, name: &[u8]) {
        if name.is_empty() {
            self.out.push("<empty name> ");
        }
        for (i, &c) in name.iter().enumerate() {
            if c.is_ascii_alphabetic()
                || matches!(c, b'-' | b'$' | b'.' | b'_')
                || (i > 0 && c.is_ascii_digit())
            {
                self.out.format(format_args!("{}", char::from(c)));
            } else {
                self.out.format(format_args!("\\{c:02X}"));
            }
        }
    }

    /// Metadata `id` as a value: a value with its type, or as
    /// [`metadata_reference`](Self::metadata_reference).
    pub(super) fn metadata_value(&mut self, id: u32) {
        if let Some(MetadataNode::Node {
            code: METADATA_ARG_LIST,
            ops,
        }) = self.node(id)
        {
            self.out.push("!DIArgList(");
            self.list(ops, ", ", |w, &v| w.metadata_reference(low32(v)));
            self.out.push(")");
            return;
        }
        self.metadata_reference(id);
    }

    /// Metadata `id` where it's referred to: a value, a string, an
    /// expression, or `!N`.
    pub(super) fn metadata_reference(&mut self, id: u32) {
        match self.node(id) {
            Some(MetadataNode::Value { value, .. }) => self.typed_value(*value),
            Some(MetadataNode::String(s)) => {
                self.out.push("!");
                self.out.quoted(s);
            }
            Some(MetadataNode::Node {
                code: METADATA_EXPRESSION,
                ops,
            }) => self.expression_node(ops),
            Some(MetadataNode::Node { code, ops }) if self.text.by_name() => {
                // What it is, as far as it goes: nodes can go in circles.
                if self.node_depth >= MAX_NODE_DEPTH || *code == METADATA_LOCATION {
                    self.out.push("!{...}");
                } else {
                    self.node_depth += 1;
                    self.node_body(*code, ops);
                    self.node_depth -= 1;
                }
            }
            _ => match self.text.numbering.number(self.body_index, id) {
                Some(n) => self.out.format(format_args!("!{n}")),
                None => self.out.push("<badref>"),
            },
        }
    }

    /// `#dbg_value(ptr %x, !1, !DIExpression(), !2)`.
    pub(super) fn debug_record(&mut self, records: &FunctionRecords, r: &Record) {
        let ops = records.ops(r);
        let at = |i: usize| low32(ops.get(i).copied().unwrap_or(0));
        if r.code == FUNC_CODE_DEBUG_RECORD_LABEL {
            self.out.push("#dbg_label(");
            self.metadata_value(at(1));
            self.out.push(", ");
            self.metadata_value(at(0));
            self.out.push(")");
            return;
        }
        self.out.push(match r.code {
            FUNC_CODE_DEBUG_RECORD_DECLARE => "#dbg_declare(",
            FUNC_CODE_DEBUG_RECORD_DECLARE_VALUE => "#dbg_declare_value(",
            FUNC_CODE_DEBUG_RECORD_ASSIGN => "#dbg_assign(",
            _ => "#dbg_value(",
        });
        if r.code == FUNC_CODE_DEBUG_RECORD_VALUE_SIMPLE {
            let v = if self.module().version >= 1 {
                r.next.wrapping_sub(at(3))
            } else {
                at(3)
            };
            self.typed_value(v);
        } else {
            self.metadata_value(at(3));
        }
        for i in [1, 2] {
            self.out.push(", ");
            self.metadata_value(at(i));
        }
        if r.code == FUNC_CODE_DEBUG_RECORD_ASSIGN {
            // The assignment's ID, address, and the address's expression.
            for i in [4, 6, 5] {
                self.out.push(", ");
                self.metadata_value(at(i));
            }
        }
        self.out.push(", ");
        self.metadata_value(at(0));
        self.out.push(")");
    }

    /// `!DIExpression(...)`: operations by name.
    pub(super) fn expression_node(&mut self, ops: &[u64]) {
        let elements = ops.get(1..).unwrap_or(&[]);
        self.out.push("!DIExpression(");
        if let Some(operations) = operations(elements) {
            self.list(operations, ", ", |w, (name, op, arguments)| {
                w.out.push(name);
                for (i, a) in arguments.iter().enumerate() {
                    w.out.push(", ");
                    match names::encoding(*a) {
                        Some(e) if op == CONVERT && i == 1 => w.out.push(e),
                        _ => w.out.format(format_args!("{a}")),
                    }
                }
            });
        } else {
            self.list(elements, ", ", |w, v| w.out.format(format_args!("{v}")));
        }
        self.out.push(")");
    }

    /// Whether metadata `id` is an integer constant, and its value.
    pub(super) fn constant_integer(&self, id: u32) -> Option<i64> {
        let Some(MetadataNode::Value { value, .. }) = self.node(id) else {
            return None;
        };
        match self.constant_of(*value)?.kind {
            ConstantKind::Integer(i) => Some(i),
            ConstantKind::Null => Some(0),
            _ => None,
        }
    }
}
