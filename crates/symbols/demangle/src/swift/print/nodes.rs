// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/NodePrinter.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Each kind of node.

use super::types::need_space_before_type;
use super::words::attached_macro_role;
use super::*;

/// Swift's `(int)index + 1` for the closure and macro numbers.
pub(super) fn plus_one(i: u64) -> i64 {
    i64::from((i as i32).wrapping_add(1))
}

impl Printer<'_> {
    pub(super) fn print_other(
        &mut self,
        n: NodeId,
        kind: Kind,
        depth: u32,
        apc: bool,
    ) -> Option<NodeId> {
        use Kind as K;
        use TypePrinting as TP;
        if let Some(role) = attached_macro_role(kind) {
            let name = self.c(n, 2);
            let name = self.node_to_string(name);
            let extra = alloc::format!("{role} macro @{name} expansion #");
            let d = self.c(n, 3);
            let i = plus_one(self.index(d));
            return self.print_entity(n, depth, apc, TP::NoType, true, &extra, i, "");
        }
        match kind {
            K::OutlinedBridgedMethod => {
                self.s("outlined bridged method (");
                let t = self.text(n);
                self.s(t);
                self.s(") of ");
            }
            K::OutlinedCopy | K::OutlinedConsume => {
                self.s(if kind == K::OutlinedCopy {
                    "outlined copy of "
                } else {
                    "outlined consume of "
                });
                self.pc(n, 0, depth);
                if self.nc(n) > 1 {
                    self.pc(n, 1, depth);
                }
            }
            K::OutlinedVariable | K::OutlinedReadOnlyObject => {
                self.s(if kind == K::OutlinedVariable {
                    "outlined variable #"
                } else {
                    "outlined read-only object #"
                });
                let i = self.index(n);
                self.num(i);
                self.s(" of ");
            }
            K::Directness => match self.index(n) {
                0 => self.s("direct "),
                1 => self.s("indirect "),
                _ => self.valid = false,
            },
            K::AnonymousContext => {
                if self.options.qualify_entities && self.options.display_extension_contexts {
                    self.pc(n, 1, depth);
                    self.s(".(unknown context at ");
                    self.pc(n, 0, depth);
                    self.s(")");
                    if self.nc(n) >= 3 {
                        let c2 = self.c(n, 2);
                        if self.nc(c2) > 0 {
                            self.s("<");
                            self.print(c2, depth + 1, false);
                            self.s(">");
                        }
                    }
                }
            }
            K::Extension => {
                if self.options.qualify_entities && self.options.display_extension_contexts {
                    self.s("(extension in ");
                    let c = self.c(n, 0);
                    self.print(c, depth + 1, true);
                    self.s("):");
                }
                self.pc(n, 1, depth);
                if self.nc(n) == 3 && !self.options.print_for_type_name {
                    self.pc(n, 2, depth);
                }
            }
            K::Variable => {
                return self.print_entity(n, depth, apc, TP::WithColon, true, "", -1, "");
            }
            K::Function | K::BoundGenericFunction => {
                return self.print_entity(n, depth, apc, TP::FunctionStyle, true, "", -1, "");
            }
            K::Subscript => {
                return self.print_entity(
                    n,
                    depth,
                    apc,
                    TP::FunctionStyle,
                    false,
                    "",
                    -1,
                    "subscript",
                );
            }
            K::Macro => {
                let tp = if self.nc(n) == 3 {
                    TP::WithColon
                } else {
                    TP::FunctionStyle
                };
                return self.print_entity(n, depth, apc, tp, true, "", -1, "");
            }
            K::FreestandingMacroExpansion | K::MacroExpansionUniqueName => {
                let extra = if kind == K::FreestandingMacroExpansion {
                    "freestanding macro expansion #"
                } else {
                    "unique name #"
                };
                let d = self.c(n, 2);
                let i = plus_one(self.index(d));
                return self.print_entity(n, depth, apc, TP::NoType, true, extra, i, "");
            }
            K::MacroExpansionLoc => {
                for (i, label) in ["module ", " file ", " line ", " column "]
                    .iter()
                    .enumerate()
                {
                    if self.nc(n) > i {
                        self.s(label);
                        self.pc(n, i, depth);
                    }
                }
            }
            K::GenericTypeParamDecl => {
                return self.print_entity(n, depth, apc, TP::NoType, true, "", -1, "");
            }
            K::ExplicitClosure | K::ImplicitClosure => {
                let tp = if self.options.show_function_argument_types {
                    TP::FunctionStyle
                } else {
                    TP::NoType
                };
                let extra = if kind == K::ExplicitClosure {
                    "closure #"
                } else {
                    "implicit closure #"
                };
                let d = self.c(n, 1);
                let i = plus_one(self.index(d));
                return self.print_entity(n, depth, apc, tp, false, extra, i, "");
            }
            K::Global => self.print_children(n, depth, None),
            K::Suffix => {
                if self.options.display_unmangled_suffix {
                    self.s(" with unmangled suffix ");
                    let t = self.text(n);
                    self.quoted(t);
                }
            }
            K::Initializer => {
                return self.print_entity(
                    n,
                    depth,
                    apc,
                    TP::NoType,
                    false,
                    "variable initialization expression",
                    -1,
                    "",
                );
            }
            K::PropertyWrapperBackingInitializer => {
                return self.print_entity(
                    n,
                    depth,
                    apc,
                    TP::NoType,
                    false,
                    "property wrapper backing initializer",
                    -1,
                    "",
                );
            }
            K::PropertyWrappedFieldInitAccessor => {
                return self.print_entity(
                    n,
                    depth,
                    apc,
                    TP::NoType,
                    false,
                    "property wrapped field init accessor",
                    -1,
                    "",
                );
            }
            K::PropertyWrapperInitFromProjectedValue => {
                return self.print_entity(
                    n,
                    depth,
                    apc,
                    TP::NoType,
                    false,
                    "property wrapper init from projected value",
                    -1,
                    "",
                );
            }
            K::DefaultArgumentInitializer => {
                let d = self.c(n, 1);
                let i = i64::from(self.index(d) as i32);
                return self.print_entity(
                    n,
                    depth,
                    apc,
                    TP::NoType,
                    false,
                    "default argument ",
                    i,
                    "",
                );
            }
            K::TypeMangling => {
                let c0 = self.c(n, 0);
                if self.k(c0) == K::LabelList {
                    let c1 = self.c(n, 1);
                    let f = self.first(c1);
                    self.print_function_type(Some(c0), f, depth);
                } else {
                    self.print(c0, depth + 1, false);
                }
            }
            K::Class
            | K::Structure
            | K::Enum
            | K::Protocol
            | K::TypeAlias
            | K::OtherNominalType => {
                return self.print_entity(n, depth, apc, TP::NoType, true, "", -1, "");
            }
            K::LocalDeclName => {
                self.pc(n, 1, depth);
                if self.options.display_local_name_contexts {
                    self.s(" #");
                    let c = self.c(n, 0);
                    let i = self.index(c).wrapping_add(1);
                    self.num(i);
                }
            }
            K::PrivateDeclName => {
                let show = self.options.show_private_discriminators;
                if self.nc(n) > 1 {
                    if show {
                        self.s("(");
                    }
                    self.pc(n, 1, depth);
                    if show {
                        self.s(" in ");
                        let c = self.c(n, 0);
                        let t = self.text(c);
                        self.s(t);
                        self.s(")");
                    }
                } else if show {
                    self.s("(in ");
                    let c = self.c(n, 0);
                    let t = self.text(c);
                    self.s(t);
                    self.s(")");
                }
            }
            K::RelatedEntityDeclName => {
                self.s("related decl '");
                let c = self.first(n);
                let t = self.text(c);
                self.s(t);
                self.s("' for ");
                self.pc(n, 1, depth);
            }
            K::Module => {
                if self.options.display_module_names {
                    let t = self.text(n);
                    self.s(t);
                }
            }
            K::Index | K::SpecializationPassID | K::Number | K::Integer => {
                let i = self.index(n);
                self.num(i);
            }
            K::NegativeInteger => {
                let i = self.index(n) as i64;
                self.snum(i);
            }
            K::FunctionType
            | K::UncurriedFunctionType
            | K::NoEscapeFunctionType
            | K::CalledOnceFunctionType
            | K::CalledAtMostOnceFunctionType
            | K::AutoClosureType
            | K::EscapingAutoClosureType
            | K::ThinFunctionType
            | K::CFunctionPointer
            | K::ObjCBlock
            | K::EscapingObjCBlock => self.print_function_type(None, n, depth),
            K::ArgumentTuple | K::YieldTypes => {
                let show = self.options.show_function_argument_types;
                self.print_function_parameters(None, n, depth, show);
            }
            K::Tuple => {
                self.s("(");
                self.print_children(n, depth, Some(", "));
                self.s(")");
            }
            K::TupleElement => {
                if let Some(label) = self.child_if(n, K::TupleElementName) {
                    let t = self.text(label);
                    self.s(t);
                    self.s(": ");
                }
                match self.child_if(n, K::Type) {
                    Some(ty) => {
                        self.print(ty, depth + 1, false);
                    }
                    None => self.valid = false,
                }
                if self.child_if(n, K::VariadicMarker).is_some() {
                    self.s("...");
                }
            }
            K::TupleElementName => {
                let t = self.text(n);
                self.s(t);
                self.s(": ");
            }
            K::Pack | K::SILPackDirect | K::SILPackIndirect => {
                match kind {
                    K::SILPackDirect => self.s("@direct Pack{"),
                    K::SILPackIndirect => self.s("@indirect Pack{"),
                    _ => self.s("Pack{"),
                }
                self.print_children(n, depth, Some(", "));
                self.s("}");
            }
            K::PackElement => {
                self.s("/* level: ");
                let c = self.c(n, 1);
                let i = self.index(c);
                self.num(i);
                self.s(" */ each ");
                self.pc(n, 0, depth);
            }
            K::ReturnType => {
                if self.nc(n) == 0 {
                    let t = self.text(n);
                    self.s(t);
                } else {
                    self.print_children(n, depth, None);
                }
            }
            K::RetroactiveConformance => {
                if self.nc(n) == 2 {
                    self.s("retroactive @ ");
                    self.pc(n, 0, depth);
                    self.pc(n, 1, depth);
                }
            }
            K::GenericSpecializationParam => {
                self.pc(n, 0, depth);
                for i in 1..self.nc(n) {
                    self.s(if i == 1 { " with " } else { " and " });
                    self.pc(n, i, depth);
                }
            }
            K::DroppedArgument => {
                self.s("param");
                let i = self.index(n);
                self.num(i);
                self.s("-removed");
            }
            K::FunctionSignatureSpecializationParamPayload => {
                if self.has_text(n) {
                    let t = self.text(n);
                    self.nested_symbol(t);
                } else if self.has_index(n) {
                    let i = self.index(n);
                    self.num(i);
                }
            }
            K::FunctionSignatureSpecializationParamKind => self.print_fssp_kind(n),
            K::BuiltinFixedArray => {
                self.s("Builtin.FixedArray<");
                self.pc(n, 0, depth);
                self.s(", ");
                self.pc(n, 1, depth);
                self.s(">");
            }
            K::BuiltinBorrow => {
                self.s("Builtin.Borrow<");
                self.pc(n, 0, depth);
                self.s(">");
            }
            K::InfixOperator | K::PrefixOperator | K::PostfixOperator => {
                let t = self.text(n);
                self.s(t);
                self.s(match kind {
                    K::InfixOperator => " infix",
                    K::PrefixOperator => " prefix",
                    _ => " postfix",
                });
            }
            K::LazyProtocolWitnessTableAccessor | K::LazyProtocolWitnessTableCacheVariable => {
                self.s(if kind == K::LazyProtocolWitnessTableAccessor {
                    "lazy protocol witness table accessor for type "
                } else {
                    "lazy protocol witness table cache variable for type "
                });
                self.pc(n, 0, depth);
                self.s(" and conformance ");
                self.pc(n, 1, depth);
            }
            K::VTableThunk => {
                self.s("vtable thunk for ");
                self.pc(n, 1, depth);
                self.s(" dispatching to ");
                self.pc(n, 0, depth);
            }
            K::ProtocolWitness => {
                self.s("protocol witness for ");
                self.pc(n, 1, depth);
                self.s(" in conformance ");
                self.pc(n, 0, depth);
            }
            K::PartialApplyForwarder | K::PartialApplyObjCForwarder => {
                if self.options.shorten_partial_apply {
                    self.s("partial apply");
                } else if kind == K::PartialApplyForwarder {
                    self.s("partial apply forwarder");
                } else {
                    self.s("partial apply ObjC forwarder");
                }
                if self.has_children(n) {
                    self.s(" for ");
                    self.print_children(n, depth, None);
                }
            }
            K::KeyPathGetterThunkHelper
            | K::KeyPathSetterThunkHelper
            | K::KeyPathUnappliedMethodThunkHelper
            | K::KeyPathAppliedMethodThunkHelper => {
                self.s(match kind {
                    K::KeyPathGetterThunkHelper => "key path getter for ",
                    K::KeyPathSetterThunkHelper => "key path setter for ",
                    K::KeyPathUnappliedMethodThunkHelper => "key path unapplied method ",
                    _ => "key path applied method ",
                });
                self.pc(n, 0, depth);
                self.s(" : ");
                for &child in self.children(n).get(1..).unwrap_or(&[]) {
                    if self.k(child) == K::IsSerialized {
                        self.s(", ");
                    }
                    self.print(child, depth + 1, false);
                }
            }
            K::KeyPathEqualsThunkHelper | K::KeyPathHashThunkHelper => {
                self.s("key path index ");
                self.s(if kind == K::KeyPathEqualsThunkHelper {
                    "equality"
                } else {
                    "hash"
                });
                self.s(" operator for ");
                let mut last_index = self.nc(n);
                let mut last = self.last(n);
                if self.k(last) == K::IsSerialized {
                    last_index -= 1;
                    last = match last_index.checked_sub(1) {
                        Some(i) => self.c(n, i),
                        None => {
                            self.valid = false;
                            return None;
                        }
                    };
                }
                if self.k(last) == K::DependentGenericSignature {
                    self.print(last, depth + 1, false);
                    last_index -= 1;
                }
                self.s("(");
                for i in 0..last_index {
                    if i != 0 {
                        self.s(", ");
                    }
                    self.pc(n, i, depth);
                }
                self.s(")");
            }
            K::FieldOffset => {
                self.pc(n, 0, depth);
                self.s("field offset for ");
                self.pc(n, 1, depth);
            }
            K::ReabstractionThunk | K::ReabstractionThunkHelper => {
                if self.options.shorten_thunk {
                    self.s("thunk for ");
                    let l = self.last(n);
                    self.print(l, depth + 1, false);
                    return None;
                }
                self.s("reabstraction thunk ");
                if kind == K::ReabstractionThunkHelper {
                    self.s("helper ");
                }
                let mut idx = 0;
                if self.nc(n) == 3 {
                    idx = 1;
                    self.pc(n, 0, depth);
                    self.s(" ");
                }
                self.s("from ");
                self.pc(n, idx + 1, depth);
                self.s(" to ");
                self.pc(n, idx, depth);
            }
            K::ReabstractionThunkHelperWithGlobalActor => {
                self.pc(n, 0, depth);
                self.s(" with global actor constraint ");
                self.pc(n, 1, depth);
            }
            K::ReabstractionThunkHelperWithSelf => {
                self.s("reabstraction thunk ");
                let mut idx = 0;
                if self.nc(n) == 4 {
                    idx = 1;
                    self.pc(n, 0, depth);
                    self.s(" ");
                }
                self.s("from ");
                self.pc(n, idx + 2, depth);
                self.s(" to ");
                self.pc(n, idx + 1, depth);
                self.s(" self ");
                self.pc(n, idx, depth);
            }
            K::AutoDiffFunction | K::AutoDiffDerivativeVTableThunk => {
                let num = self.nc(n);
                let mut prefix_end = 0;
                while prefix_end != num {
                    let c = self.c(n, prefix_end);
                    if self.k(c) == K::AutoDiffFunctionKind {
                        break;
                    }
                    prefix_end += 1;
                }
                let func_kind = self.c(n, prefix_end);
                let param_indices = self.c(n, prefix_end + 1);
                let result_indices = self.c(n, prefix_end + 2);
                if kind == K::AutoDiffDerivativeVTableThunk {
                    self.s("vtable thunk for ");
                }
                self.print(func_kind, depth + 1, false);
                self.s(" of ");
                let mut optional_gen_sig = None;
                for i in 0..prefix_end {
                    let c = self.c(n, i);
                    if i == prefix_end - 1 && self.k(c) == K::DependentGenericSignature {
                        optional_gen_sig = Some(c);
                        break;
                    }
                    self.print(c, depth + 1, false);
                }
                if self.options.shorten_thunk {
                    return None;
                }
                self.s(" with respect to parameters ");
                self.print(param_indices, depth + 1, false);
                self.s(" and results ");
                self.print(result_indices, depth + 1, false);
                if let Some(g) = optional_gen_sig
                    && self.options.display_where_clauses
                {
                    self.s(" with ");
                    self.print(g, depth + 1, false);
                }
            }
            K::AutoDiffSelfReorderingReabstractionThunk => {
                self.s("autodiff self-reordering reabstraction thunk ");
                let from = self.c(n, 0);
                let to = self.c(n, 1);
                if self.options.shorten_thunk {
                    self.s("for ");
                    self.print(from, depth + 1, false);
                    return None;
                }
                let mut i = 2;
                let c = self.c(n, i);
                let gen_sig = if self.k(c) == K::DependentGenericSignature {
                    i += 1;
                    Some(c)
                } else {
                    None
                };
                self.s("for ");
                self.pc(n, i, depth);
                if let Some(g) = gen_sig {
                    self.print(g, depth + 1, false);
                    self.s(" ");
                }
                self.s(" from ");
                self.print(from, depth + 1, false);
                self.s(" to ");
                self.print(to, depth + 1, false);
            }
            K::AutoDiffSubsetParametersThunk => {
                let num = self.nc(n);
                if num < 5 {
                    self.valid = false;
                    return None;
                }
                self.s("autodiff subset parameters thunk for ");
                let to_param_indices = self.c(n, num - 1);
                let result_indices = self.c(n, num - 2);
                let param_indices = self.c(n, num - 3);
                let kind_node = self.c(n, num - 4);
                let current = num - 5;
                self.print(kind_node, depth + 1, false);
                self.s(" from ");
                if current == 0 {
                    self.pc(n, 0, depth);
                } else {
                    for i in 0..current {
                        self.pc(n, i, depth);
                    }
                }
                if self.options.shorten_thunk {
                    return None;
                }
                self.s(" with respect to parameters ");
                self.print(param_indices, depth + 1, false);
                self.s(" and results ");
                self.print(result_indices, depth + 1, false);
                self.s(" to parameters ");
                self.print(to_param_indices, depth + 1, false);
                if current > 0 {
                    self.s(" of type ");
                    self.pc(n, current, depth);
                }
            }
            K::AutoDiffFunctionKind => match self.index(n) as u8 {
                b'f' => self.s("forward-mode derivative"),
                b'r' => self.s("reverse-mode derivative"),
                b'd' => self.s("differential"),
                b'p' => self.s("pullback"),
                _ => {}
            },
            K::DifferentiabilityWitness => {
                let num = self.nc(n);
                let last = self.last(n);
                let back = if self.k(last) == K::DependentGenericSignature {
                    4
                } else {
                    3
                };
                let Some(kind_index) = num.checked_sub(back) else {
                    self.valid = false;
                    return None;
                };
                let kn = self.c(n, kind_index);
                match self.index(kn) as u8 {
                    b'f' => self.s("forward-mode"),
                    b'r' => self.s("reverse-mode"),
                    b'd' => self.s("normal"),
                    b'l' => self.s("linear"),
                    _ => {}
                }
                self.s(" differentiability witness for ");
                let mut idx = 0;
                while idx < num {
                    let c = self.c(n, idx);
                    if self.k(c) == K::Index {
                        break;
                    }
                    self.print(c, depth + 1, false);
                    idx += 1;
                }
                idx += 1;
                self.s(" with respect to parameters ");
                self.pc(n, idx, depth);
                self.s(" and results ");
                self.pc(n, idx + 1, depth);
                idx += 2;
                if idx < num {
                    self.s(" with ");
                    self.pc(n, idx, depth);
                }
            }
            K::IndexSubset => {
                self.s("{");
                let t = self.text(n);
                let mut any = false;
                for (i, c) in t.bytes().enumerate() {
                    if c != b'S' {
                        continue;
                    }
                    if any {
                        self.s(", ");
                    }
                    self.num(i as u64);
                    any = true;
                }
                self.s("}");
            }
            K::TypeSymbolicReference | K::OpaqueTypeDescriptorSymbolicReference => {
                self.s(if kind == K::TypeSymbolicReference {
                    "type symbolic reference 0x"
                } else {
                    "opaque type symbolic reference 0x"
                });
                match self.tree.payload(n) {
                    Payload::RemoteAddress(a, space) => {
                        self.hex(a);
                        self.s(" (");
                        self.num(u64::from(space));
                        self.s(")");
                    }
                    Payload::Index(i) => self.hex(i),
                    _ => {}
                }
            }
            K::ProtocolSymbolicReference => {
                self.s("protocol symbolic reference 0x");
                let i = self.index(n);
                self.hex(i);
            }
            K::AssociatedConformanceDescriptor | K::DefaultAssociatedConformanceAccessor => {
                self.s(if kind == K::AssociatedConformanceDescriptor {
                    "associated conformance descriptor for "
                } else {
                    "default associated conformance accessor for "
                });
                self.pc(n, 0, depth);
                self.s(".");
                self.pc(n, 1, depth);
                self.s(": ");
                self.pc(n, 2, depth);
            }
            K::AssociatedTypeMetadataAccessor => {
                self.s("associated type metadata accessor for ");
                self.pc(n, 1, depth);
                self.s(" in ");
                self.pc(n, 0, depth);
            }
            K::BaseConformanceDescriptor => {
                self.s("base conformance descriptor for ");
                self.pc(n, 0, depth);
                self.s(": ");
                self.pc(n, 1, depth);
            }
            K::AssociatedTypeWitnessTableAccessor => {
                self.s("associated type witness table accessor for ");
                self.pc(n, 1, depth);
                self.s(" : ");
                self.pc(n, 2, depth);
                self.s(" in ");
                self.pc(n, 0, depth);
            }
            K::BaseWitnessTableAccessor => {
                self.s("base witness table accessor for ");
                self.pc(n, 1, depth);
                self.s(" in ");
                self.pc(n, 0, depth);
            }
            K::ValueWitness => {
                let c = self.first(n);
                match Self::value_witness_name(self.index(c)) {
                    Some(name) => self.s(name),
                    None => self.valid = false,
                }
                self.s(if self.options.shorten_value_witness {
                    " for "
                } else {
                    " value witness for "
                });
                self.pc(n, 1, depth);
            }
            K::BoundGenericClass
            | K::BoundGenericStructure
            | K::BoundGenericEnum
            | K::BoundGenericProtocol
            | K::BoundGenericOtherNominalType
            | K::BoundGenericTypeAlias => self.print_bound_generic(n, depth),
            K::Metatype => {
                let mut idx = 0;
                if self.nc(n) == 2 {
                    self.pc(n, 0, depth);
                    self.s(" ");
                    idx = 1;
                }
                let c = self.c(n, idx);
                let ty = self.c(c, 0);
                self.print_with_parens(ty, depth);
                self.s(if self.is_existential_type(ty) {
                    ".Protocol"
                } else {
                    ".Type"
                });
            }
            K::ConstrainedExistential => {
                self.s("any ");
                self.pc(n, 0, depth);
                self.s("<");
                self.pc(n, 1, depth);
                self.s(">");
            }
            K::ConstrainedExistentialRequirementList => self.print_children(n, depth, Some(", ")),
            K::ExistentialMetatype => {
                let mut idx = 0;
                if self.nc(n) == 2 {
                    self.pc(n, 0, depth);
                    self.s(" ");
                    idx = 1;
                }
                self.pc(n, idx, depth);
                self.s(".Type");
            }
            K::AssociatedTypeRef => {
                self.pc(n, 0, depth);
                self.s(".");
                let c = self.c(n, 1);
                let t = self.text(c);
                self.s(t);
            }
            K::ProtocolList => {
                let type_list = self.c(n, 0);
                if self.nc(type_list) == 0 {
                    self.s("Any");
                } else {
                    self.print_children(type_list, depth, Some(" & "));
                }
            }
            K::ProtocolListWithClass => {
                if self.nc(n) < 2 {
                    return None;
                }
                let protocols = self.c(n, 0);
                self.pc(n, 1, depth);
                self.s(" & ");
                if self.nc(protocols) < 1 {
                    return None;
                }
                let type_list = self.c(protocols, 0);
                self.print_children(type_list, depth, Some(" & "));
            }
            K::ProtocolListWithAnyObject => {
                if self.nc(n) < 1 {
                    return None;
                }
                let protocols = self.c(n, 0);
                if self.nc(protocols) < 1 {
                    return None;
                }
                let type_list = self.c(protocols, 0);
                if self.nc(type_list) > 0 {
                    self.print_children(type_list, depth, Some(" & "));
                    self.s(" & ");
                }
                if self.options.qualify_entities && self.options.display_stdlib_module {
                    self.s(STDLIB_NAME);
                    self.s(".");
                }
                self.s("AnyObject");
            }
            K::Allocator => {
                let c = self.c(n, 0);
                let name = if self.k(c) == K::Class {
                    "__allocating_init"
                } else {
                    "init"
                };
                return self.print_entity(n, depth, apc, TP::FunctionStyle, false, name, -1, "");
            }
            K::Constructor => {
                let has_name = self.nc(n) > 2;
                return self.print_entity(
                    n,
                    depth,
                    apc,
                    TP::FunctionStyle,
                    has_name,
                    "init",
                    -1,
                    "",
                );
            }
            K::Destructor => {
                return self.print_entity(n, depth, apc, TP::NoType, false, "deinit", -1, "");
            }
            K::Deallocator | K::IsolatedDeallocator => {
                let c = self.c(n, 0);
                let name = match (self.k(c) == K::Class, kind == K::Deallocator) {
                    (true, true) => "__deallocating_deinit",
                    (true, false) => "__isolated_deallocating_deinit",
                    _ => "deinit",
                };
                return self.print_entity(n, depth, apc, TP::NoType, false, name, -1, "");
            }
            K::IVarInitializer => {
                return self.print_entity(
                    n,
                    depth,
                    apc,
                    TP::NoType,
                    false,
                    "__ivar_initializer",
                    -1,
                    "",
                );
            }
            K::IVarDestroyer => {
                return self.print_entity(
                    n,
                    depth,
                    apc,
                    TP::NoType,
                    false,
                    "__ivar_destroyer",
                    -1,
                    "",
                );
            }
            K::ProtocolConformance => {
                let c0 = self.c(n, 0);
                let c1 = self.c(n, 1);
                let c2 = self.c(n, 2);
                if self.nc(n) == 4 {
                    self.s("property behavior storage of ");
                    self.print(c2, depth + 1, false);
                    self.s(" in ");
                    self.print(c0, depth + 1, false);
                    self.s(" : ");
                    self.print(c1, depth + 1, false);
                } else {
                    self.print(c0, depth + 1, false);
                    if self.options.display_protocol_conformances {
                        self.s(" : ");
                        self.print(c1, depth + 1, false);
                        self.s(" in ");
                        self.print(c2, depth + 1, false);
                    }
                }
            }
            K::TypeList => self.print_children(n, depth, None),
            K::ImplDifferentiabilityKind => {
                self.s("@differentiable");
                match self.index(n) as u8 {
                    b'l' => self.s("(_linear)"),
                    b'f' => self.s("(_forward)"),
                    b'r' => self.s("(reverse)"),
                    _ => {}
                }
            }
            K::ImplCoroutineKind => {
                let t = self.text(n);
                if !t.is_empty() {
                    self.s("@");
                    self.s(t);
                }
            }
            K::ImplParameterResultDifferentiability
            | K::ImplParameterSending
            | K::ImplParameterIsolated
            | K::ImplParameterImplicitLeading => {
                let t = self.text(n);
                if !t.is_empty() {
                    self.s(t);
                    self.s(" ");
                }
            }
            K::ImplFunctionConvention => {
                self.s("@convention(");
                match self.nc(n) {
                    1 => {
                        let c = self.c(n, 0);
                        let t = self.text(c);
                        self.s(t);
                    }
                    2 => {
                        let c = self.c(n, 0);
                        let t = self.text(c);
                        self.s(t);
                        self.s(", mangledCType: \"");
                        self.pc(n, 1, depth);
                        self.s("\"");
                    }
                    _ => {}
                }
                self.s(")");
            }
            K::ImplFunctionConventionName => {}
            K::ImplErrorResult | K::ImplYield => {
                self.s(if kind == K::ImplErrorResult {
                    "@error "
                } else {
                    "@yields "
                });
                self.print_children(n, depth, Some(" "));
            }
            K::ImplParameter | K::ImplResult => {
                self.pc(n, 0, depth);
                self.s(" ");
                if self.nc(n) == 3 {
                    self.pc(n, 1, depth);
                }
                if self.nc(n) == 4 {
                    self.pc(n, 1, depth);
                    self.pc(n, 2, depth);
                }
                let l = self.last(n);
                self.print(l, depth + 1, false);
            }
            K::ImplFunctionType => self.print_impl_function_type(n, depth),
            K::ImplInvocationSubstitutions => {
                self.s("for <");
                let c = self.c(n, 0);
                self.print_children(c, depth, Some(", "));
                self.s(">");
            }
            K::ImplPatternSubstitutions => {
                self.s("@substituted ");
                self.pc(n, 0, depth);
                self.s(" for <");
                let c = self.c(n, 1);
                self.print_children(c, depth, Some(", "));
                self.s(">");
            }
            K::DependentPseudogenericSignature | K::DependentGenericSignature => {
                self.print_generic_signature(n, depth);
            }
            K::DependentGenericConformanceRequirement => {
                self.pc(n, 0, depth);
                self.s(": ");
                self.pc(n, 1, depth);
            }
            K::DependentGenericInverseConformanceRequirement => {
                self.pc(n, 0, depth);
                self.s(": ~");
                let c = self.c(n, 1);
                match self.index(c) {
                    0 => self.s("Swift.Copyable"),
                    1 => self.s("Swift.Escapable"),
                    2 => self.s("Swift.Deinitable"),
                    i => {
                        self.s("Swift.<bit ");
                        self.num(i);
                        self.s(">");
                    }
                }
            }
            K::DependentGenericLayoutRequirement => {
                self.pc(n, 0, depth);
                self.s(": ");
                let layout = self.c(n, 1);
                let name = match self.text(layout).as_bytes().first() {
                    Some(b'U') => "_UnknownLayout",
                    Some(b'R') => "_RefCountedObject",
                    Some(b'N') => "_NativeRefCountedObject",
                    Some(b'C') => "AnyObject",
                    Some(b'D') => "_NativeClass",
                    Some(b'T' | b'E' | b'e') => "_Trivial",
                    Some(b'M' | b'm') => "_TrivialAtMost",
                    _ => "",
                };
                self.s(name);
                if self.nc(n) > 2 {
                    self.s("(");
                    self.pc(n, 2, depth);
                    if self.nc(n) > 3 {
                        self.s(", ");
                        self.pc(n, 3, depth);
                    }
                    self.s(")");
                }
            }
            K::DependentGenericSameTypeRequirement => {
                self.pc(n, 0, depth);
                self.s(" == ");
                self.pc(n, 1, depth);
            }
            K::DependentGenericSameShapeRequirement => {
                self.pc(n, 0, depth);
                self.s(".shape == ");
                self.pc(n, 1, depth);
                self.s(".shape");
            }
            K::DependentGenericParamType => {
                // (`unsigned`s in Swift.)
                let c1 = self.c(n, 1);
                let index = u64::from(self.index(c1) as u32);
                let c0 = self.c(n, 0);
                let d = u64::from(self.index(c0) as u32);
                generic_parameter_name(&mut self.out, d, index);
            }
            K::DependentGenericType => {
                self.pc(n, 0, depth);
                let dep_ty = self.c(n, 1);
                if need_space_before_type(self, dep_ty) {
                    self.s(" ");
                }
                self.print(dep_ty, depth + 1, false);
            }
            K::DependentMemberType => {
                self.pc(n, 0, depth);
                self.s(".");
                self.pc(n, 1, depth);
            }
            K::DependentAssociatedTypeRef => {
                if self.nc(n) > 1 {
                    self.pc(n, 1, depth);
                    self.s(".");
                }
                self.pc(n, 0, depth);
            }
            K::DifferentiableFunctionType => {
                self.s("@differentiable");
                match self.index(n) as u8 {
                    b'f' => self.s("(_forward)"),
                    b'r' => self.s("(reverse)"),
                    b'l' => self.s("(_linear)"),
                    _ => {}
                }
                self.s(" ");
            }
            K::GlobalActorFunctionType => {
                if self.nc(n) > 0 {
                    self.s("@");
                    self.pc(n, 0, depth);
                    self.s(" ");
                }
            }
            K::TypedThrowsAnnotation => {
                self.s(" throws(");
                if self.nc(n) == 1 {
                    self.pc(n, 0, depth);
                }
                self.s(")");
            }
            K::SILBoxTypeWithLayout => {
                let layout = self.c(n, 0);
                let mut generic_args = None;
                if self.nc(n) == 3 {
                    self.pc(n, 1, depth);
                    self.s(" ");
                    generic_args = Some(self.c(n, 2));
                }
                self.print(layout, depth + 1, false);
                if let Some(args) = generic_args {
                    self.s(" <");
                    self.print_children(args, depth, Some(", "));
                    self.s(">");
                }
            }
            K::SILBoxLayout => {
                self.s("{");
                for i in 0..self.nc(n) {
                    if i > 0 {
                        self.s(",");
                    }
                    self.s(" ");
                    self.pc(n, i, depth);
                }
                self.s(" }");
            }
            K::SILBoxImmutableField | K::SILBoxMutableField => {
                self.s(if kind == K::SILBoxImmutableField {
                    "let "
                } else {
                    "var "
                });
                self.pc(n, 0, depth);
            }
            K::AssocTypePath => self.print_children(n, depth, Some(".")),
            K::AssociatedTypeGenericParamRef => {
                self.s("generic parameter reference for associated type ");
                self.print_children(n, depth, None);
            }
            K::AnyProtocolConformanceList => {
                if self.nc(n) > 0 {
                    self.s("(");
                    self.print_children(n, depth, Some(", "));
                    self.s(")");
                }
            }
            K::ConcreteProtocolConformance => {
                self.s("concrete protocol conformance ");
                if self.has_index(n) {
                    self.s("#");
                    let i = self.index(n);
                    self.num(i);
                    self.s(" ");
                }
                self.pc(n, 0, depth);
                self.s(" to ");
                self.pc(n, 1, depth);
                if self.nc(n) > 2 {
                    let c2 = self.c(n, 2);
                    if self.nc(c2) > 0 {
                        self.s(" with conditional requirements: ");
                        self.print(c2, depth + 1, false);
                    }
                }
            }
            K::PackProtocolConformance
            | K::DependentAssociatedConformance
            | K::ProtocolConformanceRefInTypeModule
            | K::ProtocolConformanceRefInProtocolModule
            | K::ProtocolConformanceRefInOtherModule => {
                self.s(match kind {
                    K::PackProtocolConformance => "pack protocol conformance ",
                    K::DependentAssociatedConformance => "dependent associated conformance ",
                    K::ProtocolConformanceRefInTypeModule => {
                        "protocol conformance ref (type's module) "
                    }
                    K::ProtocolConformanceRefInProtocolModule => {
                        "protocol conformance ref (protocol's module) "
                    }
                    _ => "protocol conformance ref (retroactive) ",
                });
                self.print_children(n, depth, None);
            }
            K::DependentProtocolConformanceAssociated
            | K::DependentProtocolConformanceInherited
            | K::DependentProtocolConformanceRoot => {
                self.s(match kind {
                    K::DependentProtocolConformanceAssociated => {
                        "dependent associated protocol conformance "
                    }
                    K::DependentProtocolConformanceInherited => {
                        "dependent inherited protocol conformance "
                    }
                    _ => "dependent root protocol conformance ",
                });
                let c2 = self.c(n, 2);
                self.print_optional_index(c2);
                self.pc(n, 0, depth);
                self.s(" to ");
                self.pc(n, 1, depth);
            }
            K::DependentProtocolConformanceOpaque => {
                self.s("opaque result conformance ");
                self.pc(n, 0, depth);
                self.s(" of ");
                self.pc(n, 1, depth);
            }
            K::SugaredOptional => {
                let c = self.c(n, 0);
                self.print_with_parens(c, depth);
                self.s("?");
            }
            K::SugaredArray => {
                self.s("[");
                self.pc(n, 0, depth);
                self.s("]");
            }
            K::SugaredInlineArray | K::SugaredDictionary => {
                self.s("[");
                self.pc(n, 0, depth);
                self.s(if kind == K::SugaredInlineArray {
                    " of "
                } else {
                    " : "
                });
                self.pc(n, 1, depth);
                self.s("]");
            }
            K::SugaredParen => {
                self.s("(");
                self.pc(n, 0, depth);
                self.s(")");
            }
            K::OpaqueReturnTypeOf => {
                self.s("<<opaque return type of ");
                self.print_children(n, depth, None);
                self.s(">>");
            }
            K::OpaqueType => {
                self.pc(n, 0, depth);
                self.s(".");
                self.pc(n, 1, depth);
            }
            K::AccessorFunctionReference => {
                self.s("accessor function at ");
                let i = self.index(n);
                self.num(i);
            }
            K::GlobalVariableOnceToken | K::GlobalVariableOnceFunction => {
                self.s(if kind == K::GlobalVariableOnceToken {
                    "one-time initialization token for "
                } else {
                    "one-time initialization function for "
                });
                // (Swift calls `printContext` here and ignores its answer.)
                self.pc(n, 1, depth);
            }
            K::GlobalVariableOnceDeclList => {
                if self.nc(n) == 1 {
                    self.pc(n, 0, depth);
                } else {
                    self.s("(");
                    self.print_children(n, depth, Some(", "));
                    self.s(")");
                }
            }
            K::CheckedObjCAsyncCompletionHandlerImpl | K::ObjCAsyncCompletionHandlerImpl => {
                if kind == K::CheckedObjCAsyncCompletionHandlerImpl {
                    self.s("checked ");
                }
                self.s("@objc completion handler block implementation for ");
                if self.nc(n) >= 4 {
                    self.pc(n, 3, depth);
                }
                self.pc(n, 0, depth);
                self.s(" with result type ");
                self.pc(n, 1, depth);
                let c = self.c(n, 2);
                match self.index(c) {
                    0 => {}
                    1 => self.s(" nonzero on error"),
                    2 => self.s(" zero on error"),
                    _ => self.s(" <invalid error flag>"),
                }
            }
            K::AsyncAwaitResumePartialFunction | K::AsyncSuspendResumePartialFunction => {
                if self.options.show_async_resume_partial {
                    self.s("(");
                    self.pc(n, 0, depth);
                    self.s(")");
                    self.s(if kind == K::AsyncAwaitResumePartialFunction {
                        " await resume partial function for "
                    } else {
                        " suspend resume partial function for "
                    });
                }
            }
            K::ExtendedExistentialTypeShape => {
                // Swift reads children 1 and 2 here, past the end of the
                // node its demangler builds; the signature (if any) is the
                // first child and the type the last.
                let saved = self.options.display_where_clauses;
                self.options.display_where_clauses = true;
                let gen_sig = if self.nc(n) == 2 {
                    Some(self.c(n, 0))
                } else {
                    None
                };
                let ty = self.last(n);
                self.s("existential shape for ");
                if let Some(g) = gen_sig {
                    self.print(g, depth + 1, false);
                    self.s(" ");
                }
                self.s("any ");
                self.print(ty, depth + 1, false);
                self.options.display_where_clauses = saved;
            }
            K::UniqueExtendedExistentialTypeShapeSymbolicReference
            | K::NonUniqueExtendedExistentialTypeShapeSymbolicReference
            | K::ObjectiveCProtocolSymbolicReference => {
                self.s(match kind {
                    K::UniqueExtendedExistentialTypeShapeSymbolicReference => {
                        "unique existential shape symbolic reference 0x"
                    }
                    K::NonUniqueExtendedExistentialTypeShapeSymbolicReference => {
                        "non-unique existential shape symbolic reference 0x"
                    }
                    _ => "objective-c protocol symbolic reference 0x",
                });
                self.print_symbolic_reference_payload(n);
            }
            K::SymbolicExtendedExistentialType => {
                let shape = self.c(n, 0);
                let unique =
                    self.k(shape) == K::UniqueExtendedExistentialTypeShapeSymbolicReference;
                self.s("symbolic existential type (");
                self.s(if unique { "" } else { "non-" });
                self.s("unique) 0x");
                self.print_symbolic_reference_payload(shape);
                self.s(" <");
                self.pc(n, 1, depth);
                if self.nc(n) > 2 {
                    self.s(", ");
                    self.pc(n, 2, depth);
                }
                self.s(">");
            }
            // The kinds printed only as parts of others (Swift aborts).
            _ => self.valid = false,
        }
        None
    }
}
