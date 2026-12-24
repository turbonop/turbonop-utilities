//! The bodies of metadata nodes: `!DISubprogram(...)` and the rest.

use turbonop_llvm_bitcode::bitstream::low32;
use turbonop_llvm_bitcode::tables::*;
use turbonop_llvm_module::MetadataNode;

use super::Writer;
use super::attribute::sign_rotated;
use super::metadata::*;
use super::names;

/// A `DISubprogram`'s record, whose layout has changed.
pub(super) struct Subprogram {
    pub(super) scope: Option<u32>,
    pub(super) file: Option<u32>,
    pub(super) ty: Option<u32>,
    pub(super) scope_line: u64,
    pub(super) containing_type: Option<u32>,
    pub(super) virtual_index: u64,
    pub(super) this_adjustment: u64,
    pub(super) flags: u64,
    pub(super) subprogram_flags: u64,
    pub(super) unit: Option<u32>,
    pub(super) template_parameters: Option<u32>,
    pub(super) declaration: Option<u32>,
    pub(super) retained_nodes: Option<u32>,
    pub(super) thrown_types: Option<u32>,
    pub(super) annotations: Option<u32>,
    pub(super) target_name: u64,
    pub(super) key_instructions: bool,
}

impl Subprogram {
    pub(super) fn new(ops: &[u64]) -> Self {
        /// The flag that said it's `main`, before it was a subprogram's.
        const OLD_MAIN: u64 = 1 << 21;
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        let has_flags = at(0) & 4 != 0;
        let has_unit = at(0) & 2 != 0;
        let (a, b) = match (has_flags, ops.len() >= 19) {
            (true, _) => (0, 0),
            (false, true) => (2, 3),
            (false, false) => (2, 2),
        };
        let mut flags = if has_flags { at(11) } else { at(13) };
        let main = flags & OLD_MAIN != 0;
        flags &= !OLD_MAIN;
        let mut subprogram_flags = if has_flags {
            at(9)
        } else {
            // Virtuality, local, definition, optimized.
            (at(11) & 3)
                | u64::from(at(7) != 0) << 2
                | u64::from(at(8) != 0) << 3
                | u64::from(at(14) != 0) << 4
        };
        if main {
            subprogram_flags |= 1 << 8;
        }
        let since = |length: usize| has_flags && ops.len() >= length;
        Self {
            scope: reference(at(1)),
            file: reference(at(4)),
            ty: reference(at(6)),
            scope_line: at(7 + a),
            containing_type: reference(at(8 + a)),
            virtual_index: at(10 + a),
            this_adjustment: if has_flags || ops.len() >= 20 {
                at(16 + b)
            } else {
                0
            },
            flags,
            subprogram_flags,
            unit: reference(at(12 + b)).filter(|_| has_unit),
            template_parameters: reference(at(13 + b)),
            declaration: reference(at(14 + b)),
            retained_nodes: reference(at(15 + b)),
            thrown_types: reference(at(17 + b)).filter(|_| has_flags || ops.len() >= 21),
            annotations: reference(at(18)).filter(|_| since(19)),
            target_name: if since(20) { at(19) } else { 0 },
            key_instructions: since(21) && at(20) != 0,
        }
    }
}

impl Writer<'_, '_, '_> {
    // A node's fields: `name: value`, commas between them.

    fn field(&mut self, name: &str) {
        if self.fields > 0 {
            self.out.push(", ");
        }
        self.fields += 1;
        self.out.push(name);
        self.out.push(": ");
    }

    fn text_field(&mut self, name: &str, v: u64, always: bool) {
        let s = self.string(v);
        if always || !s.is_empty() {
            self.field(name);
            self.out.quoted(s);
        }
    }

    fn node_field(&mut self, name: &str, id: Option<u32>, always: bool) {
        match id {
            Some(id) => {
                self.field(name);
                self.metadata_reference(id);
            }
            None if always => {
                self.field(name);
                self.out.push("null");
            }
            None => {}
        }
    }

    fn number_field(&mut self, name: &str, v: u64, always: bool) {
        if always || v != 0 {
            self.field(name);
            self.out.format(format_args!("{v}"));
        }
    }

    fn signed_field(&mut self, name: &str, v: i64) {
        self.field(name);
        self.out.format(format_args!("{v}"));
    }

    fn bool_field(&mut self, name: &str, v: bool, default: Option<bool>) {
        if default != Some(v) {
            self.field(name);
            self.out.push(if v { "true" } else { "false" });
        }
    }

    fn named_field(
        &mut self,
        name: &str,
        v: u64,
        names: impl Fn(u64) -> Option<&'static str>,
        always: bool,
    ) {
        if always || v != 0 {
            self.field(name);
            match names(v) {
                Some(n) => self.out.push(n),
                None => self.out.format(format_args!("{v}")),
            }
        }
    }

    /// A size or an offset: a number, or metadata.
    fn size_field(&mut self, name: &str, is_metadata: bool, v: u64) {
        if !is_metadata {
            self.number_field(name, v, false);
            return;
        }
        let id = reference(v);
        match id.and_then(|id| self.constant_integer(id)) {
            Some(i) => self.number_field(name, i.cast_unsigned(), false),
            None => self.node_field(name, id, false),
        }
    }

    /// A bound: a signed number, or metadata.
    fn bound_field(&mut self, name: &str, id: Option<u32>) {
        match id.and_then(|id| self.constant_integer(id)) {
            Some(i) => self.signed_field(name, i),
            None => self.node_field(name, id, false),
        }
    }

    /// Flags' names: a choice in the low two bits, then what `groups` say is
    /// said together, then one at a time.
    fn flags_field(&mut self, name: &str, v: u64, flags: &[(u32, &str)], groups: &[u32]) {
        let mut left = low32(v);
        let mut found = Vec::new();
        for mask in groups {
            let part = left & mask;
            if let Some((_, n)) = flags.iter().find(|(f, _)| part != 0 && *f == part) {
                found.push(*n);
                left &= !part;
            }
        }
        for (f, n) in flags {
            if f.is_power_of_two() && left & f != 0 {
                found.push(n);
                left &= !f;
            }
        }
        self.field(name);
        let none = found.is_empty();
        self.list(found, " | ", |w, n| w.out.push(n));
        if left != 0 || none {
            let separator = if none { "" } else { " | " };
            self.out.format(format_args!("{separator}{left}"));
        }
    }

    fn di_flags(&mut self, v: u64) {
        if v != 0 {
            // Access; how a member's pointer is represented; an indirect
            // virtual base.
            self.flags_field("flags", v, names::DI_FLAGS, &[3, 3 << 16, 0x24]);
        }
    }

    /// Writes a node, as it's defined: `!{...}`, `distinct !DIFile(...)`.
    pub(super) fn node_body(&mut self, code: u32, ops: &[u64]) {
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        let distinct = match code {
            METADATA_NODE | METADATA_OLD_NODE | METADATA_OLD_FN_NODE => false,
            METADATA_DISTINCT_NODE | METADATA_COMPILE_UNIT => true,
            METADATA_SUBPROGRAM => at(0) & 1 != 0 || Subprogram::new(ops).subprogram_flags & 8 != 0,
            _ => at(0) & 1 != 0,
        };
        if distinct {
            self.out.push("distinct ");
        }
        let outer = core::mem::take(&mut self.fields);
        match code {
            METADATA_NODE | METADATA_DISTINCT_NODE => {
                self.out.push("!{");
                self.list(ops, ", ", |w, &v| match reference(v) {
                    Some(id) => w.metadata_reference(id),
                    None => w.out.push("null"),
                });
                self.out.push("}");
            }
            METADATA_LAYERLOCLIST => {
                self.out.push("!DILayerLocList(");
                self.list(ops.iter().skip(1), ", ", |w, &v| {
                    w.metadata_reference(low32(v));
                });
                self.out.push(")");
            }
            METADATA_EXPRESSION => self.expression_node(ops),
            _ => {
                self.out.format(format_args!("!{}(", class(code)));
                self.scope_node(code, ops);
                self.out.push(")");
            }
        }
        self.fields = outer;
    }

    /// The fields of a location, a file, or a scope; or another's.
    fn scope_node(&mut self, code: u32, ops: &[u64]) {
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        let node = |i: usize| reference(at(i));
        match code {
            METADATA_LOCATION => {
                self.number_field("line", at(1), true);
                self.number_field("column", at(2), false);
                self.node_field("scope", Some(low32(at(3))), true);
                self.node_field("inlinedAt", node(4), false);
                self.bool_field("isImplicitCode", at(5) != 0, Some(false));
                self.number_field("atomGroup", at(6), false);
                self.number_field("atomRank", at(7), false);
                self.node_field("irlayers", node(8), false);
            }
            METADATA_LAYERLOC => {
                self.number_field("line", at(1), true);
                self.number_field("column", at(2), false);
                self.node_field("file", Some(low32(at(3))), true);
                self.text_field("kind", at(4).saturating_add(1), true);
            }
            METADATA_FILE => {
                self.text_field("filename", at(1), true);
                self.text_field("directory", at(2), true);
                // A checksum of kind 0 is none.
                if at(3) != 0 {
                    let kind = match at(3) {
                        1 => "CSK_MD5",
                        2 => "CSK_SHA1",
                        3 => "CSK_SHA256",
                        _ => "CSK_unknown",
                    };
                    self.field("checksumkind");
                    self.out.push(kind);
                    self.text_field("checksum", at(4), true);
                }
                if at(5) != 0 {
                    self.text_field("source", at(5), true);
                }
            }
            METADATA_COMPILE_UNIT => self.compile_unit(ops),
            METADATA_SUBPROGRAM => self.subprogram(ops),
            METADATA_LEXICAL_BLOCK => {
                self.node_field("scope", node(1), true);
                self.node_field("file", node(2), false);
                self.number_field("line", at(3), false);
                self.number_field("column", at(4), false);
            }
            METADATA_LEXICAL_BLOCK_FILE => {
                self.node_field("scope", node(1), true);
                self.node_field("file", node(2), false);
                self.number_field("discriminator", at(3), true);
            }
            METADATA_NAMESPACE => {
                self.text_field("name", at(if ops.len() == 5 { 3 } else { 2 }), false);
                self.node_field("scope", node(1), true);
                self.bool_field("exportSymbols", at(0) & 2 != 0, Some(false));
            }
            METADATA_COMMON_BLOCK => {
                self.node_field("scope", node(1), true);
                self.node_field("declaration", node(2), true);
                self.text_field("name", at(3), false);
                self.node_field("file", node(4), false);
                self.number_field("line", at(5), false);
            }
            METADATA_MODULE => {
                // Its file is since version 11.
                let o = usize::from(ops.len() >= 8);
                self.node_field("scope", node(1 + o), true);
                self.text_field("name", at(2 + o), false);
                self.text_field("configMacros", at(3 + o), false);
                self.text_field("includePath", at(4 + o), false);
                self.text_field("apinotes", at(5 + o), false);
                self.node_field("file", node(1).filter(|_| o == 1), false);
                self.number_field("line", if ops.len() > 7 { at(7) } else { 0 }, false);
                self.bool_field("isDecl", at(8) != 0, Some(false));
            }
            METADATA_MACRO => {
                self.named_field("type", at(1), names::macinfo, true);
                self.number_field("line", at(2), false);
                self.text_field("name", at(3), false);
                self.text_field("value", at(4), false);
            }
            METADATA_MACRO_FILE => {
                self.number_field("line", at(2), false);
                self.node_field("file", node(3), true);
                self.node_field("nodes", node(4), false);
            }
            METADATA_IMPORTED_ENTITY => {
                self.named_field("tag", at(1), names::tag, true);
                self.text_field("name", at(5), false);
                self.node_field("scope", node(2), true);
                self.node_field("entity", node(3), false);
                self.node_field("file", node(6), false);
                self.number_field("line", if ops.len() >= 7 { at(4) } else { 0 }, false);
                self.node_field("elements", node(7), false);
            }
            _ => self.type_node(code, ops),
        }
    }

    fn compile_unit(&mut self, ops: &[u64]) {
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        let node = |i: usize| reference(at(i));
        const VERSIONED: u64 = 1 << 63;
        if at(1) & VERSIONED != 0 {
            let name = at(1) & !VERSIONED;
            self.named_field("sourceLanguageName", name, names::language_name, true);
            self.number_field("sourceLanguageVersion", at(22), false);
        } else {
            self.named_field("language", at(1), names::language, true);
        }
        self.node_field("file", node(2), true);
        self.text_field("producer", at(3), false);
        self.bool_field("isOptimized", at(4) != 0, None);
        self.text_field("flags", at(5), false);
        self.number_field("runtimeVersion", at(6), true);
        self.text_field("splitDebugFilename", at(7), false);
        let emission = |v| {
            Some(match v {
                0 => "NoDebug",
                1 => "FullDebug",
                2 => "LineTablesOnly",
                3 => "DebugDirectivesOnly",
                _ => return None,
            })
        };
        self.named_field("emissionKind", at(8), emission, true);
        self.node_field("enums", node(9), false);
        self.node_field("retainedTypes", node(10), false);
        self.node_field("globals", node(12), false);
        self.node_field("imports", node(13), false);
        self.node_field("macros", node(15), false);
        self.number_field("dwoId", at(14), false);
        let inlining = ops.get(16).is_none_or(|&v| v != 0);
        self.bool_field("splitDebugInlining", inlining, Some(true));
        self.bool_field("debugInfoForProfiling", at(17) != 0, Some(false));
        let tables = |v| {
            Some(match v {
                1 => "GNU",
                2 => "None",
                3 => "Apple",
                _ => return None,
            })
        };
        self.named_field("nameTableKind", at(18), tables, false);
        self.bool_field("rangesBaseAddress", at(19) != 0, Some(false));
        self.text_field("sysroot", at(20), false);
        self.text_field("sdk", at(21), false);
        self.named_field("dialect", at(23), names::language_dialect, false);
    }

    fn subprogram(&mut self, ops: &[u64]) {
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        let s = Subprogram::new(ops);
        self.text_field("name", at(2), false);
        self.text_field("linkageName", at(3), false);
        self.node_field("scope", s.scope, true);
        self.node_field("file", s.file, false);
        self.number_field("line", at(5), false);
        self.node_field("type", s.ty, false);
        self.number_field("scopeLine", s.scope_line, false);
        self.node_field("containingType", s.containing_type, false);
        if s.subprogram_flags & 3 != 0 || s.virtual_index != 0 {
            self.number_field("virtualIndex", s.virtual_index, true);
        }
        // (It's a signed 32-bit number.)
        let adjustment = low32(s.this_adjustment).cast_signed();
        if adjustment != 0 {
            self.signed_field("thisAdjustment", i64::from(adjustment));
        }
        self.di_flags(s.flags);
        self.flags_field("spFlags", s.subprogram_flags, names::SUBPROGRAM_FLAGS, &[3]);
        self.node_field("unit", s.unit, false);
        self.node_field("templateParams", s.template_parameters, false);
        self.node_field("declaration", s.declaration, false);
        self.node_field("retainedNodes", s.retained_nodes, false);
        self.node_field("thrownTypes", s.thrown_types, false);
        self.node_field("annotations", s.annotations, false);
        self.text_field("targetFuncName", s.target_name, false);
        self.bool_field("keyInstructions", s.key_instructions, Some(false));
    }

    /// The fields of a type; or another's.
    fn type_node(&mut self, code: u32, ops: &[u64]) {
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        let node = |i: usize| reference(at(i));
        let size_is_node = at(0) & 2 != 0;
        match code {
            METADATA_SUBRANGE => match at(0) >> 1 {
                0 | 1 => {
                    if at(0) >> 1 == 0 {
                        self.signed_field("count", at(1).cast_signed());
                    } else {
                        self.bound_field("count", node(1));
                    }
                    self.signed_field("lowerBound", sign_rotated(at(2)));
                }
                _ => {
                    for (i, name) in ["count", "lowerBound", "upperBound", "stride"]
                        .iter()
                        .enumerate()
                    {
                        self.bound_field(name, node(i + 1));
                    }
                }
            },
            METADATA_GENERIC_SUBRANGE => {
                for (i, name) in ["count", "lowerBound", "upperBound", "stride"]
                    .iter()
                    .enumerate()
                {
                    let id = node(i + 1);
                    match id.and_then(|id| self.constant_expression(id)) {
                        Some(v) => self.signed_field(name, v),
                        None => self.node_field(name, id, false),
                    }
                }
            }
            METADATA_ENUMERATOR => self.enumerator(ops),
            METADATA_BASIC_TYPE => {
                if at(1) != u64::from(DW_TAG_BASE_TYPE) {
                    self.named_field("tag", at(1), names::tag, true);
                }
                self.text_field("name", at(2), false);
                self.node_field("scope", node(11), false);
                self.node_field("file", node(9), false);
                self.number_field("line", at(10), false);
                self.size_field("size", size_is_node, at(3));
                self.number_field("align", at(4), false);
                self.number_field("dataSize", at(8), false);
                self.named_field("encoding", at(5), names::encoding, false);
                self.number_field("num_extra_inhabitants", at(7), false);
                self.di_flags(at(6));
            }
            METADATA_FIXED_POINT_TYPE => self.fixed_point_type(ops),
            METADATA_STRING_TYPE => {
                let located = ops.len() > 8;
                let o = if located { 6 } else { 5 };
                if at(1) != u64::from(DW_TAG_STRING_TYPE) {
                    self.named_field("tag", at(1), names::tag, true);
                }
                self.text_field("name", at(2), false);
                self.node_field("stringLength", node(3), false);
                self.node_field("stringLengthExpression", node(4), false);
                let location = node(5).filter(|_| located);
                self.node_field("stringLocationExpression", location, false);
                self.size_field("size", size_is_node, at(o));
                self.number_field("align", at(o + 1), false);
                self.named_field("encoding", at(o + 2), names::encoding, false);
                self.node_field("charType", node(9), false);
            }
            METADATA_DERIVED_TYPE => self.derived_type(ops),
            METADATA_SUBRANGE_TYPE => {
                self.text_field("name", at(1), false);
                self.node_field("scope", node(4), false);
                self.node_field("file", node(2), false);
                self.number_field("line", at(3), false);
                self.size_field("size", size_is_node, at(5));
                self.number_field("align", at(6), false);
                self.di_flags(at(7));
                self.node_field("baseType", node(8), true);
                for (i, name) in [
                    (9, "lowerBound"),
                    (10, "upperBound"),
                    (11, "stride"),
                    (12, "bias"),
                ] {
                    self.node_field(name, node(i), false);
                }
            }
            METADATA_COMPOSITE_TYPE => self.composite_type(ops),
            METADATA_SUBROUTINE_TYPE => {
                self.di_flags(at(1));
                self.named_field("cc", at(3), names::convention, false);
                self.node_field("types", node(2), true);
            }
            _ => self.entity_node(code, ops),
        }
    }

    fn enumerator(&mut self, ops: &[u64]) {
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        self.text_field("name", at(2), true);
        let unsigned = at(0) & 2 != 0;
        self.field("value");
        if at(0) & 4 != 0 {
            let words: Vec<u64> = ops
                .iter()
                .skip(3)
                .map(|&w| sign_rotated(w).cast_unsigned())
                .collect();
            // An unsigned one's top bit isn't its sign.
            let width = if unsigned {
                words.len() as u64 * 64 + 1
            } else {
                at(1)
            };
            self.out.push(&super::number::wide_integer(&words, width));
        } else if unsigned {
            self.out
                .format(format_args!("{}", sign_rotated(at(1)).cast_unsigned()));
        } else {
            self.out.format(format_args!("{}", sign_rotated(at(1))));
        }
        if unsigned {
            self.bool_field("isUnsigned", true, None);
        }
    }

    fn fixed_point_type(&mut self, ops: &[u64]) {
        const RATIONAL: u64 = 2;
        const SIGNED_FIXED: u64 = 0x0D;
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        let mut rest = ops.get(9..).unwrap_or(&[]);
        let numerator = take_wide(&mut rest);
        let denominator = take_wide(&mut rest);
        let after = |i: usize| rest.get(i).copied().unwrap_or(0);
        if at(1) != u64::from(DW_TAG_BASE_TYPE) {
            self.named_field("tag", at(1), names::tag, true);
        }
        self.text_field("name", at(2), false);
        self.node_field("scope", reference(after(2)), false);
        self.node_field("file", reference(after(0)), false);
        self.number_field("line", after(1), false);
        self.size_field("size", at(0) & 2 != 0, at(3));
        self.number_field("align", at(4), false);
        self.named_field("encoding", at(5), names::encoding, false);
        self.di_flags(at(6));
        let kind = |v| {
            Some(match v {
                0 => "Binary",
                1 => "Decimal",
                RATIONAL => "Rational",
                _ => return None,
            })
        };
        self.named_field("kind", at(7), kind, true);
        if at(7) == RATIONAL {
            let extra = u64::from(at(5) != SIGNED_FIXED);
            for (name, (width, words)) in [("numerator", numerator), ("denominator", denominator)] {
                self.field(name);
                self.out
                    .push(&super::number::wide_integer(&words, width + extra));
            }
        } else if low32(at(8)) != 0 {
            self.signed_field("factor", i64::from(low32(at(8)).cast_signed()));
        }
    }

    fn derived_type(&mut self, ops: &[u64]) {
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        let node = |i: usize| reference(at(i));
        let is_node = at(0) & 2 != 0;
        self.named_field("tag", at(1), names::tag, true);
        self.text_field("name", at(2), false);
        self.node_field("scope", node(5), false);
        self.node_field("file", node(3), false);
        self.number_field("line", at(4), false);
        self.node_field("baseType", node(6), true);
        self.size_field("size", is_node, at(7));
        self.number_field("align", at(8), false);
        self.size_field("offset", is_node, at(9));
        self.di_flags(at(10));
        self.node_field("extraData", node(11), false);
        if let Some(space) = at(12).checked_sub(1) {
            self.number_field("dwarfAddressSpace", space, true);
        }
        self.node_field("annotations", node(13), false);
        let authentication = at(14);
        if authentication != 0 {
            let bit = |n: u32| authentication >> n & 1 != 0;
            self.number_field("ptrAuthKey", authentication & 0xF, false);
            self.bool_field("ptrAuthIsAddressDiscriminated", bit(4), None);
            self.number_field(
                "ptrAuthExtraDiscriminator",
                authentication >> 5 & 0xFFFF,
                false,
            );
            self.bool_field("ptrAuthIsaPointer", bit(21), None);
            self.bool_field("ptrAuthAuthenticatesNullValues", bit(22), None);
        }
    }

    fn composite_type(&mut self, ops: &[u64]) {
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        let node = |i: usize| reference(at(i));
        let is_node = at(0) & 4 != 0;
        self.named_field("tag", at(1), names::tag, true);
        self.text_field("name", at(2), false);
        self.node_field("scope", node(5), false);
        self.node_field("file", node(3), false);
        self.number_field("line", at(4), false);
        self.node_field("baseType", node(6), false);
        self.size_field("size", is_node, at(7));
        self.number_field("align", at(8), false);
        self.size_field("offset", is_node, at(9));
        self.number_field("num_extra_inhabitants", at(22), false);
        self.di_flags(at(10));
        self.node_field("elements", node(11), false);
        self.named_field("runtimeLang", at(12), names::language, false);
        self.node_field("vtableHolder", node(13), false);
        self.node_field("templateParams", node(14), false);
        self.text_field("identifier", at(15), false);
        self.node_field("discriminator", node(16), false);
        self.node_field("dataLocation", node(17), false);
        self.node_field("associated", node(18), false);
        self.node_field("allocated", node(19), false);
        self.bound_field("rank", node(20));
        self.node_field("annotations", node(21), false);
        self.node_field("specification", node(23), false);
        // (An enumeration's kind, or none.)
        if let Some(&kind) = ops.get(24).filter(|&&k| k != u64::from(u32::MAX)) {
            self.named_field("enumKind", kind, names::enum_kind, true);
        }
        self.node_field("bitStride", node(25), false);
    }

    /// The fields of a variable, a label, a parameter, or a property.
    fn entity_node(&mut self, code: u32, ops: &[u64]) {
        let at = |i: usize| ops.get(i).copied().unwrap_or(0);
        let node = |i: usize| reference(at(i));
        match code {
            METADATA_TEMPLATE_TYPE => {
                self.text_field("name", at(1), false);
                self.node_field("type", node(2), true);
                self.bool_field("defaulted", at(3) != 0, Some(false));
            }
            METADATA_TEMPLATE_VALUE => {
                if at(1) != u64::from(DW_TAG_TEMPLATE_VALUE_PARAMETER) {
                    self.named_field("tag", at(1), names::tag, true);
                }
                let new = ops.len() == 6;
                self.text_field("name", at(2), false);
                self.node_field("type", node(3), false);
                self.bool_field("defaulted", new && at(4) != 0, Some(false));
                self.node_field("value", node(if new { 5 } else { 4 }), true);
            }
            METADATA_GLOBAL_VAR => {
                let version = at(0) >> 1;
                self.text_field("name", at(2), false);
                self.text_field("linkageName", at(3), false);
                self.node_field("scope", node(1), true);
                self.node_field("file", node(4), false);
                self.number_field("line", at(5), false);
                self.node_field("type", node(6), false);
                self.bool_field("isLocal", at(7) != 0, None);
                self.bool_field("isDefinition", at(8) != 0, None);
                let declaration = if version >= 2 { 9 } else { 10 };
                self.node_field("declaration", node(declaration), false);
                let parameters = node(10).filter(|_| version >= 2);
                self.node_field("templateParams", parameters, false);
                self.number_field("align", at(11), false);
                self.node_field("annotations", node(12), false);
            }
            METADATA_LOCAL_VAR => {
                let o = local_variable_tag(ops);
                let aligned = at(0) & 2 != 0;
                self.text_field("name", at(2 + o), false);
                self.number_field("arg", at(6 + o), false);
                self.node_field("scope", node(1 + o), true);
                self.node_field("file", node(3 + o), false);
                self.number_field("line", at(4 + o), false);
                self.node_field("type", node(5 + o), false);
                self.di_flags(at(7 + o));
                self.number_field("align", if aligned { at(8) } else { 0 }, false);
                self.node_field("annotations", node(9).filter(|_| aligned), false);
            }
            METADATA_LABEL => {
                self.node_field("scope", node(1), true);
                self.text_field("name", at(2), false);
                self.node_field("file", node(3), false);
                self.number_field("line", at(4), true);
                self.number_field("column", at(5), false);
                self.bool_field("isArtificial", at(0) & 2 != 0, Some(false));
                if let Some(&index) = ops.get(6).filter(|&&v| v != u64::MAX) {
                    self.number_field("coroSuspendIdx", index, true);
                }
            }
            METADATA_GLOBAL_VAR_EXPR => {
                self.node_field("var", node(1), false);
                if at(2) == 0 {
                    self.field("expr");
                    self.out.push("!DIExpression()");
                } else {
                    self.node_field("expr", node(2), false);
                }
            }
            METADATA_OBJC_PROPERTY => {
                self.text_field("name", at(1), false);
                self.node_field("file", node(2), false);
                self.number_field("line", at(3), false);
                self.text_field("setter", at(4), false);
                self.text_field("getter", at(5), false);
                self.number_field("attributes", at(6), false);
                self.node_field("type", node(7), false);
            }
            METADATA_PROPERTY => {
                self.text_field("name", at(1), false);
                self.node_field("file", node(2), false);
                self.number_field("line", at(3), false);
                self.node_field("type", node(4), false);
                self.node_field("backing_storage", node(5), false);
            }
            METADATA_GENERIC_DEBUG => {
                self.named_field("tag", at(1), names::tag, true);
                self.text_field("header", at(3), false);
                if ops.len() > 4 {
                    self.field("operands");
                    self.out.push("{");
                    self.list(ops.iter().skip(4), ", ", |w, &v| match reference(v) {
                        Some(id) => w.metadata_reference(id),
                        None => w.out.push("null"),
                    });
                    self.out.push("}");
                }
            }
            // An assignment's ID is nothing but itself.
            _ => {}
        }
    }

    /// The value of an expression that's one signed constant.
    fn constant_expression(&self, id: u32) -> Option<i64> {
        const CONSTS: u64 = 0x11;
        match self.node(id)? {
            MetadataNode::Node {
                code: METADATA_EXPRESSION,
                ops,
            } => match ops.get(1..)? {
                [CONSTS, v] => Some(v.cast_signed()),
                _ => None,
            },
            _ => None,
        }
    }
}

const DW_TAG_STRING_TYPE: u32 = 0x12;
const DW_TAG_BASE_TYPE: u32 = 0x24;
const DW_TAG_TEMPLATE_VALUE_PARAMETER: u32 = 0x30;

/// `DW_OP_LLVM_convert`: its second operand is an encoding.
pub(super) const CONVERT: u64 = 0x1001;

/// An operation of an expression: its name, code, and arguments.
type Operation<'o> = (&'static str, u64, &'o [u64]);

/// An expression's operations; none if it's not one LLVM knows.
pub(super) fn operations(mut elements: &[u64]) -> Option<Vec<Operation<'_>>> {
    let mut out = Vec::new();
    while let Some(&op) = elements.first() {
        let arguments = match op {
            // DW_OP_bregN; DW_OP_LLVM_fragment, convert, and extract_bits;
            // DW_OP_bregx.
            0x70..=0x8F => 1,
            0x1000 | CONVERT | 0x1006 | 0x1007 | 0x92 => 2,
            // constu, consts, deref_size, xderef_size, plus_uconst, regx;
            // DW_OP_LLVM_tag_offset, entry_value, arg.
            0x10 | 0x11 | 0x94 | 0x95 | 0x23 | 0x90 | 0x1002 | 0x1003 | 0x1005 => 1,
            _ => 0,
        };
        let name = names::operation(op)?;
        out.push((name, op, elements.get(1..=arguments)?));
        elements = &elements[1 + arguments..];
    }
    Some(out)
}

/// A node's class, by its record's code.
fn class(code: u32) -> &'static str {
    match code {
        METADATA_LOCATION => "DILocation",
        METADATA_LAYERLOC => "DILayerLoc",
        METADATA_GENERIC_DEBUG => "GenericDINode",
        METADATA_SUBRANGE => "DISubrange",
        METADATA_GENERIC_SUBRANGE => "DIGenericSubrange",
        METADATA_ENUMERATOR => "DIEnumerator",
        METADATA_BASIC_TYPE => "DIBasicType",
        METADATA_FIXED_POINT_TYPE => "DIFixedPointType",
        METADATA_STRING_TYPE => "DIStringType",
        METADATA_FILE => "DIFile",
        METADATA_DERIVED_TYPE => "DIDerivedType",
        METADATA_SUBRANGE_TYPE => "DISubrangeType",
        METADATA_COMPOSITE_TYPE => "DICompositeType",
        METADATA_SUBROUTINE_TYPE => "DISubroutineType",
        METADATA_COMPILE_UNIT => "DICompileUnit",
        METADATA_SUBPROGRAM => "DISubprogram",
        METADATA_LEXICAL_BLOCK => "DILexicalBlock",
        METADATA_LEXICAL_BLOCK_FILE => "DILexicalBlockFile",
        METADATA_NAMESPACE => "DINamespace",
        METADATA_COMMON_BLOCK => "DICommonBlock",
        METADATA_MODULE => "DIModule",
        METADATA_MACRO => "DIMacro",
        METADATA_MACRO_FILE => "DIMacroFile",
        METADATA_TEMPLATE_TYPE => "DITemplateTypeParameter",
        METADATA_TEMPLATE_VALUE => "DITemplateValueParameter",
        METADATA_GLOBAL_VAR => "DIGlobalVariable",
        METADATA_GLOBAL_VAR_EXPR => "DIGlobalVariableExpression",
        METADATA_LOCAL_VAR => "DILocalVariable",
        METADATA_LABEL => "DILabel",
        METADATA_OBJC_PROPERTY => "DIObjCProperty",
        METADATA_PROPERTY => "DIProperty",
        METADATA_IMPORTED_ENTITY => "DIImportedEntity",
        METADATA_ASSIGN_ID => "DIAssignID",
        _ => "<unknown node>",
    }
}
