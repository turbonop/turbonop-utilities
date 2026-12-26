// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/OldDemangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Types, as source code and as the intermediate language have them.

use super::*;

impl OldDemangler<'_, '_> {
    pub(super) fn demangle_metatype_representation(&mut self) -> N {
        let t = match self.peek() {
            b't' => "@thin",
            b'T' => "@thick",
            b'o' => "@objc_metatype",
            _ => return None,
        };
        self.pos += 1;
        self.create_text(Kind::MetatypeRepresentation, t)
    }

    fn demangle_tuple(&mut self, is_v: IsVariadic, depth: u32) -> N {
        let tuple = self.create(Kind::Tuple)?;
        let mut elt = None;
        while !self.next_if(b'_') {
            if self.is_empty() {
                return None;
            }
            let e = self.create(Kind::TupleElement)?;
            elt = Some(e);
            if is_start_of_identifier(self.peek()) {
                let label = self.demangle_identifier(depth + 1, Some(Kind::TupleElementName))?;
                self.add(e, label);
            }
            let t = self.demangle_type(depth + 1)?;
            self.add(e, t);
            self.add(tuple, e);
        }
        if is_v == IsVariadic::Yes
            && let Some(e) = elt
        {
            let marker = self.create(Kind::VariadicMarker)?;
            self.tree.insert_child(e, 0, marker);
        }
        Some(tuple)
    }

    fn post_process_return_type_node(&mut self, out_args: NodeId) -> N {
        let n = self.create(Kind::ReturnType)?;
        self.add(n, out_args);
        Some(n)
    }

    pub(super) fn demangle_type(&mut self, depth: u32) -> N {
        let t = self.demangle_type_impl(depth)?;
        let ty = self.create(Kind::Type)?;
        self.add(ty, t);
        Some(ty)
    }

    fn demangle_function_type(&mut self, kind: Kind, depth: u32) -> N {
        let mut throws = false;
        let mut concurrent = false;
        let mut is_async = false;
        let mut diff_kind = 0u8;
        let mut global_actor = None;
        if !self.is_empty() {
            throws = self.next_if(b'z');
            concurrent = self.next_if(b'y');
            is_async = self.next_if(b'Z');
            if self.next_if(b'D') {
                let k = self.next();
                if matches!(k, b'f' | b'r' | b'd' | b'l') {
                    diff_kind = k;
                }
            }
            if self.next_if(b'Y') {
                global_actor = Some(self.demangle_type(depth + 1)?);
            }
        }
        let in_args = self.demangle_type(depth + 1)?;
        let out_args = self.demangle_type(depth + 1)?;
        let block = self.create(kind)?;
        if throws {
            let t = self.create(Kind::ThrowsAnnotation)?;
            self.add(block, t);
        }
        if is_async {
            let a = self.create(Kind::AsyncAnnotation)?;
            self.add(block, a);
        }
        if concurrent {
            let c = self.create(Kind::ConcurrentFunctionType)?;
            self.add(block, c);
        }
        if diff_kind != 0 {
            let d = self.create_index(Kind::DifferentiableFunctionType, u64::from(diff_kind))?;
            self.add(block, d);
        }
        if let Some(g) = global_actor {
            let n = self.create(Kind::GlobalActorFunctionType)?;
            self.add(n, g);
            self.add(block, n);
        }
        let in_node = self.create(Kind::ArgumentTuple)?;
        self.add(block, in_node);
        self.add(in_node, in_args);
        let r = self.post_process_return_type_node(out_args)?;
        self.add(block, r);
        Some(block)
    }

    pub(super) fn builtin(&mut self, name: &str) -> N {
        self.create_text(Kind::BuiltinTypeName, name)
    }

    fn with_type(&mut self, kind: Kind, depth: u32) -> N {
        let t = self.demangle_type(depth + 1)?;
        let n = self.create(kind)?;
        self.add(n, t);
        Some(n)
    }

    fn demangle_type_impl(&mut self, depth: u32) -> N {
        if self.too_deep(depth) || self.is_empty() {
            return None;
        }
        let c = self.next();
        match c {
            b'B' => {
                if self.is_empty() {
                    return None;
                }
                match self.next() {
                    b'b' => return self.builtin("Builtin.BridgeObject"),
                    b'B' => return self.builtin("Builtin.UnsafeValueBuffer"),
                    b'f' => {
                        if let Some(size) = self.demangle_builtin_size() {
                            return self.builtin(&alloc::format!("Builtin.FPIEEE{size}"));
                        }
                    }
                    b'i' => {
                        if let Some(size) = self.demangle_builtin_size() {
                            return self.builtin(&alloc::format!("Builtin.Int{size}"));
                        }
                    }
                    b'v' => {
                        if let Some(elts) = self.demangle_natural() {
                            if !self.next_if(b'B') {
                                return None;
                            }
                            if self.next_if(b'i') {
                                let size = self.demangle_builtin_size()?;
                                return self
                                    .builtin(&alloc::format!("Builtin.Vec{elts}xInt{size}"));
                            }
                            if self.next_if(b'f') {
                                let size = self.demangle_builtin_size()?;
                                return self
                                    .builtin(&alloc::format!("Builtin.Vec{elts}xFPIEEE{size}"));
                            }
                            if self.next_if(b'p') {
                                return self
                                    .builtin(&alloc::format!("Builtin.Vec{elts}xRawPointer"));
                            }
                        }
                    }
                    b'O' => return self.builtin("Builtin.UnknownObject"),
                    b'o' => return self.builtin("Builtin.NativeObject"),
                    b'p' => return self.builtin("Builtin.RawPointer"),
                    b't' => return self.builtin("Builtin.SILToken"),
                    b'w' => return self.builtin("Builtin.Word"),
                    _ => {}
                }
                None
            }
            b'a' => self.demangle_declaration_name(Kind::TypeAlias, depth + 1),
            b'b' => self.demangle_function_type(Kind::ObjCBlock, depth + 1),
            b'c' => self.demangle_function_type(Kind::CFunctionPointer, depth + 1),
            b'D' => self.with_type(Kind::DynamicSelf, depth),
            b'E' => {
                if !self.next_if(b'R') || !self.next_if(b'R') {
                    return None;
                }
                self.create_text(Kind::ErrorType, "")
            }
            b'F' => self.demangle_function_type(Kind::FunctionType, depth + 1),
            b'f' => self.demangle_function_type(Kind::UncurriedFunctionType, depth + 1),
            b'G' => self.demangle_bound_generic_type(depth + 1),
            b'X' => self.demangle_x_type(depth),
            b'K' => self.demangle_function_type(Kind::AutoClosureType, depth + 1),
            b'M' => self.with_type(Kind::Metatype, depth),
            b'P' => {
                if self.next_if(b'M') {
                    return self.with_type(Kind::ExistentialMetatype, depth);
                }
                self.demangle_protocol_list(depth + 1)
            }
            b'Q' => {
                if self.next_if(b'u') {
                    return self.create(Kind::OpaqueReturnType);
                }
                if self.next_if(b'U') {
                    let ordinal = self.demangle_index()?;
                    let r = self.create(Kind::OpaqueReturnType)?;
                    let i = self.create_index(Kind::OpaqueReturnTypeIndex, ordinal)?;
                    self.add(r, i);
                    return Some(r);
                }
                self.demangle_archetype_type(depth + 1)
            }
            b'q' => self.demangle_dependent_type(depth + 1),
            b'x' => self.get_dependent_generic_param_type(0, 0),
            b'w' => self.demangle_associated_type_simple(depth + 1),
            b'W' => self.demangle_associated_type_compound(depth + 1),
            b'R' | b'k' => {
                let n = self.create(if c == b'R' {
                    Kind::InOut
                } else {
                    Kind::NoDerivative
                })?;
                let t = self.demangle_type_impl(depth + 1)?;
                self.add(n, t);
                Some(n)
            }
            b'S' => self.demangle_substitution_index(),
            b'T' => self.demangle_tuple(IsVariadic::No, depth + 1),
            b't' => self.demangle_tuple(IsVariadic::Yes, depth + 1),
            b'u' => {
                let sig = self.demangle_generic_signature(depth + 1, false)?;
                let sub = self.demangle_type(depth + 1)?;
                let n = self.create(Kind::DependentGenericType)?;
                self.add(n, sig);
                self.add(n, sub);
                Some(n)
            }
            _ if is_start_of_nominal_type(c) => {
                self.demangle_declaration_name(nominal_type_marker_to_node_kind(c), depth + 1)
            }
            _ => None,
        }
    }

    /// The types that start with `X` (Swift tests for them in several
    /// places, in this order).
    fn demangle_x_type(&mut self, depth: u32) -> N {
        if self.next_if(b'b') {
            return self.with_type(Kind::SILBoxType, depth);
        }
        if self.next_if(b'B') {
            let mut signature = None;
            if self.next_if(b'G') {
                signature = Some(self.demangle_generic_signature(depth, false)?);
            }
            let layout = self.create(Kind::SILBoxLayout)?;
            while !self.next_if(b'_') {
                let kind = if self.next_if(b'm') {
                    Kind::SILBoxMutableField
                } else if self.next_if(b'i') {
                    Kind::SILBoxImmutableField
                } else {
                    return None;
                };
                let t = self.demangle_type(depth + 1)?;
                let field = self.create(kind)?;
                self.add(field, t);
                self.add(layout, field);
            }
            let mut generic_args = None;
            if signature.is_some() {
                let args = self.create(Kind::TypeList)?;
                while !self.next_if(b'_') {
                    let t = self.demangle_type(depth + 1)?;
                    self.add(args, t);
                }
                generic_args = Some(args);
            }
            let box_type = self.create(Kind::SILBoxTypeWithLayout)?;
            self.add(box_type, layout);
            if let (Some(sig), Some(args)) = (signature, generic_args) {
                self.add(box_type, sig);
                self.add(box_type, args);
            }
            return Some(box_type);
        }
        if self.next_if(b'M') {
            let repr = self.demangle_metatype_representation()?;
            let t = self.demangle_type(depth + 1)?;
            let m = self.create(Kind::Metatype)?;
            self.add(m, repr);
            self.add(m, t);
            return Some(m);
        }
        if self.next_if(b'P') {
            if self.next_if(b'M') {
                let repr = self.demangle_metatype_representation()?;
                let t = self.demangle_type(depth + 1)?;
                let m = self.create(Kind::ExistentialMetatype)?;
                self.add(m, repr);
                self.add(m, t);
                return Some(m);
            }
            return self.demangle_protocol_list(depth + 1);
        }
        if self.next_if(b'f') {
            return self.demangle_function_type(Kind::ThinFunctionType, depth + 1);
        }
        let storage = match self.peek() {
            b'o' => Some(Kind::Unowned),
            b'u' => Some(Kind::Unmanaged),
            b'w' => Some(Kind::Weak),
            _ => None,
        };
        if let Some(kind) = storage {
            self.pos += 1;
            return self.with_type(kind, depth);
        }
        if self.next_if(b'F') {
            return self.demangle_impl_function_type(depth + 1);
        }
        None
    }

    pub(super) fn demangle_reabstract_signature(
        &mut self,
        signature: NodeId,
        depth: u32,
    ) -> Option<()> {
        if self.next_if(b'G') {
            let g = self.demangle_generic_signature(depth + 1, false)?;
            self.add(signature, g);
        }
        let src = self.demangle_type(depth + 1)?;
        self.add(signature, src);
        let dest = self.demangle_type(depth + 1)?;
        self.add(signature, dest);
        Some(())
    }

    pub(super) fn demangle_impl_function_type(&mut self, depth: u32) -> N {
        let ty = self.create(Kind::ImplFunctionType)?;
        self.demangle_impl_callee_convention(ty)?;
        if self.next_if(b'C') {
            let conv = match self.next() {
                b'b' => "block",
                b'c' => "c",
                b'm' => "method",
                b'O' => "objc_method",
                b'w' => "witness_method",
                _ => return None,
            };
            let attr = self.create(Kind::ImplFunctionConvention)?;
            let name = self.create_text(Kind::ImplFunctionConventionName, conv)?;
            self.add(attr, name);
            self.add(ty, attr);
        }
        if self.next_if(b'h') {
            let a = self.create_text(Kind::ImplFunctionAttribute, "@Sendable")?;
            self.add(ty, a);
        }
        if self.next_if(b'H') {
            let a = self.create_text(Kind::ImplFunctionAttribute, "@async")?;
            self.add(ty, a);
        }
        let generic = if self.next_if(b'G') {
            Some(false)
        } else if self.next_if(b'g') {
            Some(true)
        } else {
            None
        };
        if let Some(pseudo) = generic {
            let g = self.demangle_generic_signature(depth + 1, pseudo)?;
            self.add(ty, g);
        }
        if !self.next_if(b'_') {
            return None;
        }
        while !self.next_if(b'_') {
            let p = self.demangle_impl_parameter_or_result(Kind::ImplParameter, depth + 1)?;
            self.add(ty, p);
        }
        while !self.next_if(b'_') {
            let r = self.demangle_impl_parameter_or_result(Kind::ImplResult, depth + 1)?;
            self.add(ty, r);
        }
        Some(ty)
    }

    /// Swift's `demangleImplConvention`: for the callee (0), a parameter
    /// (1) or a result (2); `None` if there is none.
    fn demangle_impl_convention(&mut self, ctxt: usize) -> Option<&'static str> {
        const TABLE: [(u8, [&str; 3]); 8] = [
            (b'a', ["", "", "@autoreleased"]),
            (b'd', ["@callee_unowned", "@unowned", "@unowned"]),
            (b'D', ["", "", "@unowned_inner_pointer"]),
            (b'g', ["@callee_guaranteed", "@guaranteed", ""]),
            (b'e', ["", "@deallocating", ""]),
            (b'i', ["", "@in", "@out"]),
            (b'l', ["", "@inout", ""]),
            (b'o', ["@callee_owned", "@owned", "@owned"]),
        ];
        if self.is_empty() {
            return None;
        }
        let c = self.peek();
        let (_, names) = TABLE.iter().find(|(m, _)| *m == c)?;
        self.pos += 1;
        let name = names[ctxt];
        (!name.is_empty()).then_some(name)
    }

    fn demangle_impl_callee_convention(&mut self, ty: NodeId) -> Option<()> {
        let attr = if self.next_if(b't') {
            "@convention(thin)"
        } else {
            self.demangle_impl_convention(0)?
        };
        let c = self.create_text(Kind::ImplConvention, attr)?;
        self.add(ty, c);
        Some(())
    }

    fn demangle_impl_parameter_or_result(&mut self, mut kind: Kind, depth: u32) -> N {
        if self.next_if(b'z') {
            if kind != Kind::ImplResult {
                return None;
            }
            kind = Kind::ImplErrorResult;
        }
        let ctxt = if kind == Kind::ImplParameter { 1 } else { 2 };
        let convention = self.demangle_impl_convention(ctxt)?;
        let t = self.demangle_type(depth + 1)?;
        let n = self.create(kind)?;
        let c = self.create_text(Kind::ImplConvention, convention)?;
        self.add(n, c);
        self.add(n, t);
        Some(n)
    }
}
