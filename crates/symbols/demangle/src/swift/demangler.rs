// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! The demangler for Swift's current mangling (`$s`, `$S`, `_T0`, `$e`, and
//! their `_`-prefixed forms): a stack machine that builds a [`Tree`].

mod archetypes;
mod conformances;
mod entities;
mod lowered;
mod special;
mod specializations;
mod types;

use alloc::string::String;
use alloc::vec::Vec;

use super::kinds::Kind;
use super::node::{NodeId, Tree};
use super::punycode;
pub(crate) use entities::VALUE_WITNESSES;

type N = Option<NodeId>;

const MAX_NUM_WORDS: usize = 26;

const MAX_IDENTIFIER_LENGTH: usize = 4 * 1024 * 1024;

/// Swift's `SubstitutionMerging::MaxRepeatCount`.
const MAX_REPEAT_COUNT: i32 = 2048;

/// The deepest the demangler recurses (Swift relies on its stack).
pub const MAX_DEPTH: u32 = 1024;

pub const STDLIB_NAME: &str = "Swift";

pub const MANGLING_MODULE_OBJC: &str = "__C";

pub const MANGLING_MODULE_CLANG_IMPORTER: &str = "__C_Synthesized";

const ASYNC_MAIN_ENTRY_POINT_NAME: &str = "async_Main";

pub(crate) fn is_lower_letter(c: u8) -> bool {
    c.is_ascii_lowercase()
}

pub(crate) fn is_upper_letter(c: u8) -> bool {
    c.is_ascii_uppercase()
}

pub(crate) fn is_digit(c: u8) -> bool {
    c.is_ascii_digit()
}

pub(crate) fn is_letter(c: u8) -> bool {
    c.is_ascii_alphabetic()
}

fn is_word_start(c: u8) -> bool {
    !is_digit(c) && c != b'_' && c != 0
}

fn is_word_end(c: u8, prev: u8) -> bool {
    c == b'_' || c == 0 || (!is_upper_letter(prev) && is_upper_letter(c))
}

/// A C++ `int` stored in a node's 64-bit index (negatives wrap, as there).
fn idx(i: i32) -> u64 {
    i64::from(i) as u64
}

fn is_decl_name(k: Kind) -> bool {
    matches!(
        k,
        Kind::Identifier
            | Kind::LocalDeclName
            | Kind::PrivateDeclName
            | Kind::RelatedEntityDeclName
            | Kind::PrefixOperator
            | Kind::PostfixOperator
            | Kind::InfixOperator
            | Kind::TypeSymbolicReference
            | Kind::ProtocolSymbolicReference
            | Kind::ObjectiveCProtocolSymbolicReference
    )
}

fn is_any_generic(k: Kind) -> bool {
    matches!(
        k,
        Kind::Structure
            | Kind::Class
            | Kind::Enum
            | Kind::Protocol
            | Kind::ProtocolSymbolicReference
            | Kind::ObjectiveCProtocolSymbolicReference
            | Kind::OtherNominalType
            | Kind::TypeAlias
            | Kind::TypeSymbolicReference
            | Kind::BuiltinTupleType
    )
}

/// Swift's `isContext`: the context node kinds, and `BuiltinTupleType`.
pub(crate) fn is_context(k: Kind) -> bool {
    k.is_context() || k == Kind::BuiltinTupleType
}

fn is_entity(k: Kind) -> bool {
    k == Kind::Type || is_context(k)
}

fn is_requirement(k: Kind) -> bool {
    matches!(
        k,
        Kind::DependentGenericParamPackMarker
            | Kind::DependentGenericParamValueMarker
            | Kind::DependentGenericSameTypeRequirement
            | Kind::DependentGenericSameShapeRequirement
            | Kind::DependentGenericLayoutRequirement
            | Kind::DependentGenericConformanceRequirement
            | Kind::DependentGenericInverseConformanceRequirement
    )
}

pub(crate) fn is_function_attr(k: Kind) -> bool {
    matches!(
        k,
        Kind::FunctionSignatureSpecialization
            | Kind::GenericSpecialization
            | Kind::GenericSpecializationPrespecialized
            | Kind::InlinedGenericFunction
            | Kind::GenericSpecializationNotReAbstracted
            | Kind::GenericPartialSpecialization
            | Kind::GenericPartialSpecializationNotReAbstracted
            | Kind::GenericSpecializationInResilienceDomain
            | Kind::ObjCAttribute
            | Kind::NonObjCAttribute
            | Kind::DynamicAttribute
            | Kind::DirectMethodReferenceAttribute
            | Kind::VTableAttribute
            | Kind::PartialApplyForwarder
            | Kind::PartialApplyObjCForwarder
            | Kind::OutlinedVariable
            | Kind::OutlinedReadOnlyObject
            | Kind::OutlinedBridgedMethod
            | Kind::MergedFunction
            | Kind::DistributedThunk
            | Kind::DistributedAccessor
            | Kind::DynamicallyReplaceableFunctionImpl
            | Kind::DynamicallyReplaceableFunctionKey
            | Kind::DynamicallyReplaceableFunctionVar
            | Kind::AsyncFunctionPointer
            | Kind::AsyncAwaitResumePartialFunction
            | Kind::AsyncSuspendResumePartialFunction
            | Kind::AccessibleFunctionRecord
            | Kind::BackDeploymentThunk
            | Kind::BackDeploymentFallback
            | Kind::BackDeploymentCopy
            | Kind::HasSymbolQuery
            | Kind::CoroFunctionPointer
            | Kind::DefaultOverride
    )
}

/// The length of a Swift mangling prefix at the start of `name` (0 if none).
pub fn mangling_prefix_length(name: &[u8]) -> usize {
    const PREFIXES: [&[u8]; 8] = [
        b"_T0",
        b"$S",
        b"_$S",
        b"$s",
        b"_$s",
        b"$e",
        b"_$e",
        b"@__swiftmacro_",
    ];
    PREFIXES
        .iter()
        .find(|p| name.starts_with(p))
        .map_or(0, |p| p.len())
}

/// The length of the async main entry point's name at the start of `name`.
pub fn async_main_entry_point_name_length(name: &[u8]) -> usize {
    let n = ASYNC_MAIN_ENTRY_POINT_NAME.as_bytes();
    if name.starts_with(n) {
        n.len()
    } else if name.first() == Some(&b'_') && name[1..].starts_with(n) {
        n.len() + 1
    } else {
        0
    }
}

/// Whether `name` is in the old mangling (`_T`).
pub fn is_old_function_type_mangling(name: &[u8]) -> bool {
    name.starts_with(b"_T")
}

/// Swift's `isSwiftSymbol`.
pub fn is_swift_symbol(name: &[u8]) -> bool {
    is_old_function_type_mangling(name)
        || async_main_entry_point_name_length(name) != 0
        || mangling_prefix_length(name) != 0
}

/// The demangler's state for one name (Swift's `Demangler`).
pub struct Demangler<'t, 'a> {
    pub tree: &'t mut Tree,
    text: &'a [u8],
    pos: usize,
    is_old_function_type_mangling: bool,
    embedded: bool,
    node_stack: Vec<NodeId>,
    substitutions: Vec<NodeId>,
    words: [(usize, usize); MAX_NUM_WORDS],
    num_words: usize,
    depth: u32,
}

impl<'t, 'a> Demangler<'t, 'a> {
    pub fn new(tree: &'t mut Tree, text: &'a [u8]) -> Self {
        Self {
            tree,
            text,
            pos: 0,
            is_old_function_type_mangling: false,
            embedded: false,
            node_stack: Vec::with_capacity(16),
            substitutions: Vec::with_capacity(16),
            words: [(0, 0); MAX_NUM_WORDS],
            num_words: 0,
            depth: 0,
        }
    }

    fn next_if_str(&mut self, s: &[u8]) -> bool {
        if self.text.get(self.pos..).is_some_and(|t| t.starts_with(s)) {
            self.pos += s.len();
            true
        } else {
            false
        }
    }

    fn peek_char(&self) -> u8 {
        self.text.get(self.pos).copied().unwrap_or(0)
    }

    fn next_char(&mut self) -> u8 {
        match self.text.get(self.pos) {
            Some(&c) => {
                self.pos += 1;
                c
            }
            None => 0,
        }
    }

    fn next_if(&mut self, c: u8) -> bool {
        if self.peek_char() != c {
            return false;
        }
        self.pos += 1;
        true
    }

    /// (Like Swift's, even at the start: there `Pos` wraps, and every read
    /// past the end gives 0.)
    fn push_back(&mut self) {
        self.pos = self.pos.wrapping_sub(1);
    }

    fn consume_all(&mut self) -> &'a [u8] {
        let s = self.text.get(self.pos..).unwrap_or(&[]);
        self.pos = self.text.len();
        s
    }

    fn remaining(&self) -> usize {
        self.text.len().saturating_sub(self.pos)
    }

    fn push_node(&mut self, n: NodeId) {
        self.node_stack.push(n);
    }

    fn pop_node(&mut self) -> N {
        self.node_stack.pop()
    }

    fn pop_kind(&mut self, kind: Kind) -> N {
        let &top = self.node_stack.last()?;
        if self.tree.kind(top) != kind {
            return None;
        }
        self.node_stack.pop()
    }

    fn pop_if(&mut self, pred: impl Fn(Kind) -> bool) -> N {
        let &top = self.node_stack.last()?;
        if !pred(self.tree.kind(top)) {
            return None;
        }
        self.node_stack.pop()
    }

    fn add_substitution(&mut self, n: N) {
        if let Some(n) = n {
            self.substitutions.push(n);
        }
    }

    fn create(&mut self, k: Kind) -> N {
        self.tree.create(k)
    }

    fn create_text(&mut self, k: Kind, t: &str) -> N {
        self.tree.create_text(k, t)
    }

    fn create_bytes(&mut self, k: Kind, t: &[u8]) -> N {
        let s = String::from_utf8_lossy(t);
        self.tree.create_text(k, &s)
    }

    fn create_index(&mut self, k: Kind, i: u64) -> N {
        self.tree.create_index(k, i)
    }

    fn add_child(&mut self, parent: N, child: N) -> N {
        self.tree.add_child_opt(parent, child)
    }

    fn create_with_child(&mut self, k: Kind, child: N) -> N {
        self.tree.create_with_child(k, child)
    }

    fn create_type(&mut self, child: N) -> N {
        self.create_with_child(Kind::Type, child)
    }

    fn create_with_children(&mut self, k: Kind, children: &[N]) -> N {
        self.tree.create_with_children(k, children)
    }

    fn create_with_popped_type(&mut self, k: Kind) -> N {
        let t = self.pop_kind(Kind::Type);
        self.create_with_child(k, t)
    }

    fn kind(&self, n: NodeId) -> Kind {
        self.tree.kind(n)
    }

    fn num_children(&self, n: NodeId) -> usize {
        self.tree.num_children(n)
    }

    fn child(&self, n: NodeId, i: usize) -> N {
        self.tree.child(n, i)
    }

    fn first_child(&self, n: NodeId) -> N {
        self.tree.first_child(n)
    }

    fn change_kind(&mut self, node: N, new_kind: Kind) -> N {
        let node = node?;
        let new = if self.tree.has_text(node) {
            let t = String::from(self.tree.text(node));
            self.create_text(new_kind, &t)?
        } else if self.tree.has_index(node) {
            let i = self.tree.index(node);
            self.create_index(new_kind, i)?
        } else {
            self.create(new_kind)?
        };
        let children: Vec<NodeId> = self.tree.children(node).to_vec();
        for c in children {
            self.tree.add_child(new, c);
        }
        Some(new)
    }

    fn too_complex(&self) -> bool {
        self.tree.overflow
    }

    /// Swift's `demangleSymbol`.
    pub fn demangle_symbol(&mut self) -> N {
        let name = self.text;
        if self.next_if_str(b"_Tt") {
            // (Swift passes the whole name, `_Tt` and all.)
            return super::old::demangle_old_symbol_as_node(self.tree, name);
        }
        let prefix = mangling_prefix_length(name);
        if prefix == 0 {
            let len = async_main_entry_point_name_length(name);
            if len == 0 {
                return None;
            }
            self.pos += len;
            let n = self.create(Kind::AsyncMainEntryPoint)?;
            self.push_node(n);
        } else {
            if name.starts_with(b"$e") {
                self.embedded = true;
            }
            self.is_old_function_type_mangling = is_old_function_type_mangling(name);
            self.pos += prefix;
        }
        if !self.parse_and_push_nodes() {
            return None;
        }
        let top = self.create(Kind::Global)?;
        let suffix = self.pop_kind(Kind::Suffix);
        let mut parent = top;
        while let Some(attr) = self.pop_if(is_function_attr) {
            self.tree.add_child(parent, attr);
            if matches!(
                self.kind(attr),
                Kind::PartialApplyForwarder | Kind::PartialApplyObjCForwarder
            ) {
                parent = attr;
            }
        }
        let stack = core::mem::take(&mut self.node_stack);
        for &nd in &stack {
            if self.kind(nd) == Kind::Type {
                let c = self.first_child(nd)?;
                self.tree.add_child(parent, c);
            } else {
                self.tree.add_child(parent, nd);
            }
        }
        self.node_stack = stack;
        if let Some(s) = suffix {
            self.tree.add_child(top, s);
        }
        if self.num_children(top) == 0 || self.too_complex() {
            return None;
        }
        Some(top)
    }

    /// Swift's `demangleType`.
    pub fn demangle_type(&mut self) -> N {
        if !self.parse_and_push_nodes() {
            return None;
        }
        let result = self.pop_node();
        if self.pop_node().is_some() || self.too_complex() {
            return None;
        }
        result
    }

    fn parse_and_push_nodes(&mut self) -> bool {
        while self.pos < self.text.len() {
            if self.peek_char() == 0 {
                return true;
            }
            let Some(n) = self.demangle_operator() else {
                return false;
            };
            if self.too_complex() {
                return false;
            }
            self.push_node(n);
        }
        true
    }

    fn demangle_type_mangling(&mut self) -> N {
        let ty = self.pop_kind(Kind::Type);
        let labels = self.pop_function_param_labels(ty);
        let tm = self.create(Kind::TypeMangling);
        self.add_child(tm, labels);
        self.add_child(tm, ty)
    }

    /// Symbolic references need a resolver, which there isn't: they don't
    /// demangle (as with `swift-demangle`).
    fn demangle_symbolic_reference(&mut self, _raw_kind: u8) -> N {
        if self.pos + 4 > self.text.len() {
            return None;
        }
        self.pos += 4;
        None
    }

    fn demangle_type_annotation(&mut self) -> N {
        match self.next_char() {
            b'a' => self.create(Kind::AsyncAnnotation),
            b'A' => self.create(Kind::IsolatedAnyFunctionType),
            b'b' => self.create(Kind::ConcurrentFunctionType),
            b'c' => {
                let t = self.pop_type_and_get_child();
                self.create_with_child(Kind::GlobalActorFunctionType, t)
            }
            b'C' => self.create(Kind::NonIsolatedCallerFunctionType),
            b'i' => {
                let t = self.pop_type_and_get_child();
                let n = self.create_with_child(Kind::Isolated, t);
                self.create_type(n)
            }
            b'j' => self.demangle_differentiable_function_type(),
            b'k' => {
                let t = self.pop_type_and_get_child();
                let n = self.create_with_child(Kind::NoDerivative, t);
                self.create_type(n)
            }
            b'K' => {
                let t = self.pop_type_and_get_child();
                self.create_with_child(Kind::TypedThrowsAnnotation, t)
            }
            b't' => {
                let t = self.pop_type_and_get_child();
                let n = self.create_with_child(Kind::CompileTimeLiteral, t);
                self.create_type(n)
            }
            b'g' => {
                let t = self.pop_type_and_get_child();
                let n = self.create_with_child(Kind::ConstValue, t);
                self.create_type(n)
            }
            b'T' => self.create(Kind::SendingResultFunctionType),
            b'u' => {
                let t = self.pop_type_and_get_child();
                let n = self.create_with_child(Kind::Sending, t);
                self.create_type(n)
            }
            _ => None,
        }
    }

    pub(crate) fn demangle_operator(&mut self) -> N {
        // (It doesn't recurse; Swift's limit stands, should it ever.)
        if self.depth >= MAX_DEPTH {
            self.tree.overflow = true;
            return None;
        }
        self.depth += 1;
        let r = self.demangle_operator_inner();
        self.depth -= 1;
        r
    }

    fn demangle_operator_inner(&mut self) -> N {
        loop {
            let c = self.next_char();
            return match c {
                0xFF => continue,
                1..=0x0C => self.demangle_symbolic_reference(c),
                b'A' => self.demangle_multi_substitutions(),
                b'B' => self.demangle_builtin_type(),
                b'C' => self.demangle_any_generic_type(Kind::Class),
                b'D' => self.demangle_type_mangling(),
                b'E' => self.demangle_extension_context(),
                b'F' => self.demangle_plain_function(),
                b'G' => self.demangle_bound_generic_type(),
                b'H' => match self.next_char() {
                    b'A' => self.demangle_dependent_protocol_conformance_associated(),
                    b'C' => self.demangle_concrete_protocol_conformance(),
                    b'D' => self.demangle_dependent_protocol_conformance_root(),
                    b'I' => self.demangle_dependent_protocol_conformance_inherited(),
                    b'O' => self.demangle_dependent_protocol_conformance_opaque(),
                    b'P' => {
                        let p = self.pop_protocol();
                        self.create_with_child(Kind::ProtocolConformanceRefInTypeModule, p)
                    }
                    b'p' => {
                        let p = self.pop_protocol();
                        self.create_with_child(Kind::ProtocolConformanceRefInProtocolModule, p)
                    }
                    b'X' => self.demangle_pack_protocol_conformance(),
                    b'c' => {
                        let p = self.pop_protocol_conformance();
                        self.create_with_child(Kind::ProtocolConformanceDescriptorRecord, p)
                    }
                    b'n' => self.create_with_popped_type(Kind::NominalTypeDescriptorRecord),
                    b'o' => {
                        let p = self.pop_node();
                        self.create_with_child(Kind::OpaqueTypeDescriptorRecord, p)
                    }
                    b'r' => {
                        let p = self.pop_protocol();
                        self.create_with_child(Kind::ProtocolDescriptorRecord, p)
                    }
                    b'F' => self.create(Kind::AccessibleFunctionRecord),
                    _ => {
                        self.push_back();
                        self.push_back();
                        self.demangle_identifier()
                    }
                },
                b'I' => self.demangle_impl_function_type(),
                b'K' => self.create(Kind::ThrowsAnnotation),
                b'L' => self.demangle_local_identifier(),
                b'M' => self.demangle_metatype(),
                b'N' => {
                    let t = self.pop_kind(Kind::Type);
                    self.create_with_child(Kind::TypeMetadata, t)
                }
                b'O' => self.demangle_any_generic_type(Kind::Enum),
                b'P' => self.demangle_any_generic_type(Kind::Protocol),
                b'Q' => self.demangle_archetype(),
                b'R' => self.demangle_generic_requirement(),
                b'S' => self.demangle_standard_substitution(),
                b'T' => self.demangle_thunk_or_specialization(),
                b'V' => self.demangle_any_generic_type(Kind::Structure),
                b'W' => self.demangle_witness(),
                b'X' => self.demangle_special_type(),
                b'Y' => self.demangle_type_annotation(),
                b'Z' => {
                    let e = self.pop_if(is_entity);
                    self.create_with_child(Kind::Static, e)
                }
                b'a' => self.demangle_any_generic_type(Kind::TypeAlias),
                b'c' => self.pop_function_type(Kind::FunctionType, false),
                b'd' => self.create(Kind::VariadicMarker),
                b'f' => self.demangle_function_entity(),
                b'g' => self.demangle_retroactive_conformance(),
                b'h' => {
                    let t = self.pop_type_and_get_child();
                    let n = self.create_with_child(Kind::Shared, t);
                    self.create_type(n)
                }
                b'i' => self.demangle_subscript(),
                b'l' => self.demangle_generic_signature(false),
                b'm' => {
                    let t = self.pop_kind(Kind::Type);
                    let n = self.create_with_child(Kind::Metatype, t);
                    self.create_type(n)
                }
                b'n' => {
                    let t = self.pop_type_and_get_child();
                    let n = self.create_with_child(Kind::Owned, t);
                    self.create_type(n)
                }
                b'o' => self.demangle_operator_identifier(),
                b'p' => self.demangle_protocol_list_type(),
                b'q' => {
                    let n = self.demangle_generic_param_index();
                    self.create_type(n)
                }
                b'r' => self.demangle_generic_signature(true),
                b's' => self.create_text(Kind::Module, STDLIB_NAME),
                b't' => self.pop_tuple(),
                b'u' => self.demangle_generic_type(),
                b'v' => self.demangle_variable(),
                b'w' => self.demangle_value_witness(),
                b'x' => {
                    let n = self.get_dependent_generic_param_type(0, 0);
                    self.create_type(n)
                }
                b'y' => self.create(Kind::EmptyList),
                b'z' => {
                    let t = self.pop_type_and_get_child();
                    let n = self.create_with_child(Kind::InOut, t);
                    self.create_type(n)
                }
                b'_' => self.create(Kind::FirstElementMarker),
                b'.' => {
                    self.push_back();
                    let s = self.consume_all();
                    self.create_bytes(Kind::Suffix, s)
                }
                b'$' => self.demangle_integer_type(),
                _ => {
                    self.push_back();
                    self.demangle_identifier()
                }
            };
        }
    }

    fn demangle_natural(&mut self) -> i32 {
        if !is_digit(self.peek_char()) {
            return -1000;
        }
        let mut num: u64 = 0;
        loop {
            let c = self.peek_char();
            if !is_digit(c) {
                return num as i32;
            }
            num = 10 * num + u64::from(c - b'0');
            if num > i32::MAX as u64 {
                return -1000;
            }
            self.next_char();
        }
    }

    fn demangle_index(&mut self) -> i32 {
        if self.next_if(b'_') {
            return 0;
        }
        let num = self.demangle_natural();
        if (0..i32::MAX).contains(&num) && self.next_if(b'_') {
            return num + 1;
        }
        -1000
    }

    fn demangle_index_as_node(&mut self) -> N {
        let idx = self.demangle_index();
        if idx >= 0 {
            return self.create_index(Kind::Number, idx as u64);
        }
        None
    }

    fn demangle_multi_substitutions(&mut self) -> N {
        let mut repeat_count: i32 = -1;
        loop {
            let c = self.next_char();
            if c == 0 {
                return None;
            }
            if is_lower_letter(c) {
                let nd = self.push_multi_substitutions(repeat_count, usize::from(c - b'a'))?;
                self.push_node(nd);
                repeat_count = -1;
                continue;
            }
            if is_upper_letter(c) {
                return self.push_multi_substitutions(repeat_count, usize::from(c - b'A'));
            }
            if c == b'_' {
                let idx = (repeat_count as u32).wrapping_add(27) as usize;
                return self.substitutions.get(idx).copied();
            }
            self.push_back();
            repeat_count = self.demangle_natural();
            if repeat_count < 0 {
                return None;
            }
        }
    }

    fn push_multi_substitutions(&mut self, repeat_count: i32, idx: usize) -> N {
        let &nd = self.substitutions.get(idx)?;
        if repeat_count > MAX_REPEAT_COUNT {
            return None;
        }
        let mut r = repeat_count;
        while r > 1 {
            self.push_node(nd);
            r -= 1;
        }
        Some(nd)
    }

    fn create_swift_type(&mut self, kind: Kind, name: &str) -> N {
        let m = self.create_text(Kind::Module, STDLIB_NAME);
        let i = self.create_text(Kind::Identifier, name);
        let n = self.create_with_children(kind, &[m, i]);
        self.create_type(n)
    }

    fn demangle_standard_substitution(&mut self) -> N {
        match self.next_char() {
            b'o' => self.create_text(Kind::Module, MANGLING_MODULE_OBJC),
            b'C' => self.create_text(Kind::Module, MANGLING_MODULE_CLANG_IMPORTER),
            b'g' => {
                let opt = self.create_swift_type(Kind::Enum, "Optional");
                let t = self.pop_kind(Kind::Type);
                let list = self.create_with_child(Kind::TypeList, t);
                let bge = self.create_with_children(Kind::BoundGenericEnum, &[opt, list]);
                let ty = self.create_type(bge);
                self.add_substitution(ty);
                ty
            }
            _ => {
                self.push_back();
                let repeat_count = self.demangle_natural();
                if repeat_count > MAX_REPEAT_COUNT {
                    return None;
                }
                let second = self.next_if(b'c');
                let c = self.next_char();
                let nd = self.create_standard_substitution(c, second)?;
                let mut r = repeat_count;
                while r > 1 {
                    self.push_node(nd);
                    r -= 1;
                }
                Some(nd)
            }
        }
    }

    fn create_standard_substitution(&mut self, subst: u8, second_level: bool) -> N {
        let (kind, name) = if second_level {
            standard_type_concurrency(subst)?
        } else {
            standard_type(subst)?
        };
        self.create_swift_type(kind, name)
    }

    fn demangle_identifier(&mut self) -> N {
        let mut has_word_substs = false;
        let mut is_punycoded = false;
        let c = self.peek_char();
        if !is_digit(c) {
            return None;
        }
        if c == b'0' {
            self.next_char();
            if self.peek_char() == b'0' {
                self.next_char();
                is_punycoded = true;
            } else {
                has_word_substs = true;
            }
        }
        let mut ident: Vec<u8> = Vec::new();
        loop {
            while has_word_substs && is_letter(self.peek_char()) {
                let c = self.next_char();
                let word_idx = if is_lower_letter(c) {
                    usize::from(c - b'a')
                } else {
                    has_word_substs = false;
                    usize::from(c - b'A')
                };
                if word_idx >= self.num_words {
                    return None;
                }
                let (s, l) = self.words[word_idx];
                ident.extend_from_slice(&self.text[s..s + l]);
                if ident.len() > MAX_IDENTIFIER_LENGTH {
                    return None;
                }
            }
            if self.next_if(b'0') {
                break;
            }
            let num_chars = self.demangle_natural();
            if num_chars <= 0 {
                return None;
            }
            if is_punycoded {
                self.next_if(b'_');
            }
            let num_chars = num_chars as usize;
            if num_chars > self.remaining() {
                return None;
            }
            let start = self.pos;
            let slice = &self.text[start..start + num_chars];
            if is_punycoded {
                let decoded = punycode::decode_utf8(slice)?;
                ident.extend_from_slice(decoded.as_bytes());
                if ident.len() > MAX_IDENTIFIER_LENGTH {
                    return None;
                }
            } else {
                ident.extend_from_slice(slice);
                if ident.len() > MAX_IDENTIFIER_LENGTH {
                    return None;
                }
                let mut word_start: isize = -1;
                for idx in 0..=num_chars {
                    let c = if idx < num_chars { slice[idx] } else { 0 };
                    if word_start >= 0 && is_word_end(c, slice[idx - 1]) {
                        if idx as isize - word_start >= 2 && self.num_words < MAX_NUM_WORDS {
                            self.words[self.num_words] =
                                (start + word_start as usize, idx - word_start as usize);
                            self.num_words += 1;
                        }
                        word_start = -1;
                    }
                    if word_start < 0 && is_word_start(c) {
                        word_start = idx as isize;
                    }
                }
            }
            self.pos += num_chars;
            if !has_word_substs {
                break;
            }
        }
        if ident.is_empty() {
            return None;
        }
        let n = self.create_bytes(Kind::Identifier, &ident);
        self.add_substitution(n);
        n
    }

    fn demangle_operator_identifier(&mut self) -> N {
        let ident = self.pop_kind(Kind::Identifier)?;
        const TABLE: &[u8; 26] = b"& @/= >    <*!|+?%-~   ^ .";
        let mut op: Vec<u8> = Vec::new();
        for &c in self.tree.text(ident).as_bytes() {
            if c >= 0x80 {
                op.push(c);
                continue;
            }
            if !is_lower_letter(c) {
                return None;
            }
            let o = TABLE[usize::from(c - b'a')];
            if o == b' ' {
                return None;
            }
            op.push(o);
        }
        match self.next_char() {
            b'i' => self.create_bytes(Kind::InfixOperator, &op),
            b'p' => self.create_bytes(Kind::PrefixOperator, &op),
            b'P' => self.create_bytes(Kind::PostfixOperator, &op),
            _ => None,
        }
    }

    fn demangle_local_identifier(&mut self) -> N {
        if self.next_if(b'L') {
            let discriminator = self.pop_kind(Kind::Identifier);
            let name = self.pop_if(is_decl_name);
            return self.create_with_children(Kind::PrivateDeclName, &[discriminator, name]);
        }
        if self.next_if(b'l') {
            let discriminator = self.pop_kind(Kind::Identifier);
            return self.create_with_child(Kind::PrivateDeclName, discriminator);
        }
        let p = self.peek_char();
        if (b'a'..=b'j').contains(&p) || (b'A'..=b'J').contains(&p) {
            let k = self.next_char();
            let kind_nd = self.create_bytes(Kind::Identifier, &[k]);
            let name = self.pop_node();
            let result = self.create(Kind::RelatedEntityDeclName);
            self.add_child(result, kind_nd);
            return self.add_child(result, name);
        }
        let discriminator = self.demangle_index_as_node();
        let name = self.pop_if(is_decl_name);
        self.create_with_children(Kind::LocalDeclName, &[discriminator, name])
    }

    fn pop_module(&mut self) -> N {
        if let Some(ident) = self.pop_kind(Kind::Identifier) {
            return self.change_kind(Some(ident), Kind::Module);
        }
        self.pop_kind(Kind::Module)
    }

    fn pop_context(&mut self) -> N {
        if let Some(m) = self.pop_module() {
            return Some(m);
        }
        if let Some(ty) = self.pop_kind(Kind::Type) {
            if self.num_children(ty) != 1 {
                return None;
            }
            let c = self.first_child(ty)?;
            if !is_context(self.kind(c)) {
                return None;
            }
            return Some(c);
        }
        self.pop_if(is_context)
    }

    fn pop_type_and_get_child(&mut self) -> N {
        let ty = self.pop_kind(Kind::Type)?;
        if self.num_children(ty) != 1 {
            return None;
        }
        self.first_child(ty)
    }

    fn pop_type_and_get_any_generic(&mut self) -> N {
        let c = self.pop_type_and_get_child()?;
        if is_any_generic(self.kind(c)) {
            Some(c)
        } else {
            None
        }
    }
}

fn standard_type(c: u8) -> Option<(Kind, &'static str)> {
    use Kind::{Enum, Protocol, Structure};
    Some(match c {
        b'A' => (Structure, "AutoreleasingUnsafeMutablePointer"),
        b'a' => (Structure, "Array"),
        b'b' => (Structure, "Bool"),
        b'D' => (Structure, "Dictionary"),
        b'd' => (Structure, "Double"),
        b'f' => (Structure, "Float"),
        b'h' => (Structure, "Set"),
        b'I' => (Structure, "DefaultIndices"),
        b'i' => (Structure, "Int"),
        b'J' => (Structure, "Character"),
        b'N' => (Structure, "ClosedRange"),
        b'n' => (Structure, "Range"),
        b'O' => (Structure, "ObjectIdentifier"),
        b'P' => (Structure, "UnsafePointer"),
        b'p' => (Structure, "UnsafeMutablePointer"),
        b'R' => (Structure, "UnsafeBufferPointer"),
        b'r' => (Structure, "UnsafeMutableBufferPointer"),
        b'S' => (Structure, "String"),
        b's' => (Structure, "Substring"),
        b'u' => (Structure, "UInt"),
        b'V' => (Structure, "UnsafeRawPointer"),
        b'v' => (Structure, "UnsafeMutableRawPointer"),
        b'W' => (Structure, "UnsafeRawBufferPointer"),
        b'w' => (Structure, "UnsafeMutableRawBufferPointer"),
        b'q' => (Enum, "Optional"),
        b'B' => (Protocol, "BinaryFloatingPoint"),
        b'E' => (Protocol, "Encodable"),
        b'e' => (Protocol, "Decodable"),
        b'F' => (Protocol, "FloatingPoint"),
        b'G' => (Protocol, "RandomNumberGenerator"),
        b'H' => (Protocol, "Hashable"),
        b'j' => (Protocol, "Numeric"),
        b'K' => (Protocol, "BidirectionalCollection"),
        b'k' => (Protocol, "RandomAccessCollection"),
        b'L' => (Protocol, "Comparable"),
        b'l' => (Protocol, "Collection"),
        b'M' => (Protocol, "MutableCollection"),
        b'm' => (Protocol, "RangeReplaceableCollection"),
        b'Q' => (Protocol, "Equatable"),
        b'T' => (Protocol, "Sequence"),
        b't' => (Protocol, "IteratorProtocol"),
        b'U' => (Protocol, "UnsignedInteger"),
        b'X' => (Protocol, "RangeExpression"),
        b'x' => (Protocol, "Strideable"),
        b'Y' => (Protocol, "RawRepresentable"),
        b'y' => (Protocol, "StringProtocol"),
        b'Z' => (Protocol, "SignedInteger"),
        b'z' => (Protocol, "BinaryInteger"),
        _ => return None,
    })
}

fn standard_type_concurrency(c: u8) -> Option<(Kind, &'static str)> {
    use Kind::{Class, Protocol, Structure};
    Some(match c {
        b'A' => (Protocol, "Actor"),
        b'C' => (Structure, "CheckedContinuation"),
        b'c' => (Structure, "UnsafeContinuation"),
        b'E' => (Structure, "CancellationError"),
        b'e' => (Structure, "UnownedSerialExecutor"),
        b'F' => (Protocol, "Executor"),
        b'f' => (Protocol, "SerialExecutor"),
        b'G' => (Structure, "TaskGroup"),
        b'g' => (Structure, "ThrowingTaskGroup"),
        b'h' => (Protocol, "TaskExecutor"),
        b'I' => (Protocol, "AsyncIteratorProtocol"),
        b'i' => (Protocol, "AsyncSequence"),
        b'J' => (Structure, "UnownedJob"),
        b'M' => (Class, "MainActor"),
        b'P' => (Structure, "TaskPriority"),
        b'S' => (Structure, "AsyncStream"),
        b's' => (Structure, "AsyncThrowingStream"),
        b'T' => (Structure, "Task"),
        b't' => (Structure, "UnsafeCurrentTask"),
        _ => return None,
    })
}
