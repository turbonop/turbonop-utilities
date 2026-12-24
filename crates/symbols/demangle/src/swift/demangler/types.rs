// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/Demangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it, so
// that the two can be compared function by function.

//! Types: functions', tuples, packs, protocols, and the builtin ones.

use super::*;

pub(super) const BUILTIN_TYPE_NAME_PREFIX: &str = "Builtin.";

impl Demangler<'_, '_> {
    pub(super) fn demangle_builtin_type(&mut self) -> N {
        const MAX_TYPE_SIZE: i32 = 4096;
        let name = |s: &str| String::from("Builtin.") + s;
        let ty = match self.next_char() {
            b'A' => self.create_text(Kind::BuiltinTypeName, &name("ImplicitActor")),
            b'b' => self.create_text(Kind::BuiltinTypeName, &name("BridgeObject")),
            b'B' => self.create_text(Kind::BuiltinTypeName, &name("UnsafeValueBuffer")),
            b'e' => self.create_text(Kind::BuiltinTypeName, &name("Executor")),
            b'f' => {
                let size = self.demangle_index() - 1;
                if size <= 0 || size > MAX_TYPE_SIZE {
                    return None;
                }
                self.create_text(
                    Kind::BuiltinTypeName,
                    &alloc::format!("Builtin.FPIEEE{size}"),
                )
            }
            b'i' => {
                let size = self.demangle_index() - 1;
                if size <= 0 || size > MAX_TYPE_SIZE {
                    return None;
                }
                self.create_text(Kind::BuiltinTypeName, &alloc::format!("Builtin.Int{size}"))
            }
            b'I' => self.create_text(Kind::BuiltinTypeName, &name("IntLiteral")),
            b'v' => {
                let elts = self.demangle_index() - 1;
                if elts <= 0 || elts > MAX_TYPE_SIZE {
                    return None;
                }
                let elt = self.pop_type_and_get_child()?;
                if self.kind(elt) != Kind::BuiltinTypeName
                    || !self.tree.text(elt).starts_with(BUILTIN_TYPE_NAME_PREFIX)
                {
                    return None;
                }
                let s = alloc::format!(
                    "Builtin.Vec{elts}x{}",
                    &self.tree.text(elt)[BUILTIN_TYPE_NAME_PREFIX.len()..]
                );
                self.create_text(Kind::BuiltinTypeName, &s)
            }
            b'V' => {
                let element = self.pop_kind(Kind::Type)?;
                let size = self.pop_kind(Kind::Type)?;
                let t = self.create(Kind::BuiltinFixedArray)?;
                self.tree.add_child(t, size);
                self.tree.add_child(t, element);
                Some(t)
            }
            b'W' => {
                let referent = self.pop_kind(Kind::Type)?;
                let t = self.create(Kind::BuiltinBorrow)?;
                self.tree.add_child(t, referent);
                Some(t)
            }
            b'O' => self.create_text(Kind::BuiltinTypeName, &name("UnknownObject")),
            b'o' => self.create_text(Kind::BuiltinTypeName, &name("NativeObject")),
            b'p' => self.create_text(Kind::BuiltinTypeName, &name("RawPointer")),
            b'j' => self.create_text(Kind::BuiltinTypeName, &name("Job")),
            b'D' => self.create_text(Kind::BuiltinTypeName, &name("DefaultActorStorage")),
            b'd' => self.create_text(
                Kind::BuiltinTypeName,
                &name("NonDefaultDistributedActorStorage"),
            ),
            b'c' => self.create_text(Kind::BuiltinTypeName, &name("RawUnsafeContinuation")),
            b't' => self.create_text(Kind::BuiltinTypeName, &name("SILToken")),
            b'w' => self.create_text(Kind::BuiltinTypeName, &name("Word")),
            b'P' => self.create_text(Kind::BuiltinTypeName, &name("PackIndex")),
            b'T' => self.create(Kind::BuiltinTupleType),
            _ => return None,
        };
        self.create_type(ty)
    }

    pub(super) fn demangle_any_generic_type(&mut self, kind: Kind) -> N {
        let name = self.pop_if(is_decl_name);
        let ctx = self.pop_context();
        let n = self.create_with_children(kind, &[ctx, name]);
        let nty = self.create_type(n);
        self.add_substitution(nty);
        nty
    }

    pub(super) fn demangle_extension_context(&mut self) -> N {
        let gen_sig = self.pop_kind(Kind::DependentGenericSignature);
        let module = self.pop_module();
        let ty = self.pop_type_and_get_any_generic();
        let mut ext = self.create_with_children(Kind::Extension, &[module, ty]);
        if gen_sig.is_some() {
            ext = self.add_child(ext, gen_sig);
        }
        ext
    }

    /// Swift's `setParentForOpaqueReturnTypeNodes`. The parent's ID is its
    /// remangled name, which only lookups use (the printer shows nothing of
    /// it), so it is left empty here.
    pub(super) fn set_parent_for_opaque_return_type_nodes(&mut self, parent: N, visited: N) -> N {
        let (parent, visited) = (parent?, visited?);
        self.set_parent_impl(visited, 0);
        Some(parent)
    }

    /// Swift's recursive walk, in the same order, with its stack on the
    /// heap.
    pub(super) fn set_parent_impl(&mut self, node: NodeId, depth: u32) {
        let mut stack = alloc::vec![(node, depth)];
        while let Some((node, depth)) = stack.pop() {
            if depth > MAX_DEPTH {
                continue;
            }
            let k = self.kind(node);
            if k == Kind::OpaqueReturnType {
                if self
                    .tree
                    .last_child(node)
                    .is_some_and(|c| self.kind(c) == Kind::OpaqueReturnTypeParent)
                {
                    continue;
                }
                if let Some(p) = self.create_text(Kind::OpaqueReturnTypeParent, "") {
                    self.tree.add_child(node, p);
                }
                continue;
            }
            if matches!(k, Kind::Function | Kind::Variable | Kind::Subscript) {
                continue;
            }
            // The children as they are now, the first on top.
            let at = stack.len();
            stack.extend(self.tree.children(node).iter().map(|&c| (c, depth + 1)));
            stack[at..].reverse();
        }
    }

    pub(super) fn demangle_plain_function(&mut self) -> N {
        let gen_sig = self.pop_kind(Kind::DependentGenericSignature);
        let mut ty = self.pop_function_type(Kind::FunctionType, false);
        let label_list = self.pop_function_param_labels(ty);
        if gen_sig.is_some() {
            let d = self.create_with_children(Kind::DependentGenericType, &[gen_sig, ty]);
            ty = self.create_type(d);
        }
        let name = self.pop_if(is_decl_name);
        let ctx = self.pop_context();
        let result = if label_list.is_some() {
            self.create_with_children(Kind::Function, &[ctx, name, label_list, ty])
        } else {
            self.create_with_children(Kind::Function, &[ctx, name, ty])
        };
        self.set_parent_for_opaque_return_type_nodes(result, ty)
    }

    pub(crate) fn pop_function_type(&mut self, kind: Kind, has_clang_type: bool) -> N {
        let mut func_type = self.create(kind);
        let mut clang_type = None;
        if has_clang_type {
            clang_type = self.demangle_clang_type();
        }
        self.add_child(func_type, clang_type);
        let n = self.pop_kind(Kind::SendingResultFunctionType);
        self.add_child(func_type, n);
        let n = self.pop_if(|k| {
            matches!(
                k,
                Kind::GlobalActorFunctionType
                    | Kind::IsolatedAnyFunctionType
                    | Kind::NonIsolatedCallerFunctionType
            )
        });
        self.add_child(func_type, n);
        let n = self.pop_kind(Kind::DifferentiableFunctionType);
        self.add_child(func_type, n);
        let n = self.pop_if(|k| matches!(k, Kind::ThrowsAnnotation | Kind::TypedThrowsAnnotation));
        self.add_child(func_type, n);
        let n = self.pop_kind(Kind::ConcurrentFunctionType);
        self.add_child(func_type, n);
        let n = self.pop_kind(Kind::AsyncAnnotation);
        self.add_child(func_type, n);
        let n = self.pop_function_params(Kind::ArgumentTuple);
        func_type = self.add_child(func_type, n);
        let n = self.pop_kind(Kind::YieldTypes);
        self.add_child(func_type, n);
        let n = self.pop_function_params(Kind::ReturnType);
        func_type = self.add_child(func_type, n);
        self.create_type(func_type)
    }

    pub(super) fn pop_function_params(&mut self, kind: Kind) -> N {
        let params = if self.pop_kind(Kind::EmptyList).is_some() {
            let t = self.create(Kind::Tuple);
            self.create_type(t)
        } else {
            self.pop_kind(Kind::Type)
        };
        self.create_with_child(kind, params)
    }

    pub(super) fn pop_function_param_labels(&mut self, ty: N) -> N {
        if !self.is_old_function_type_mangling && self.pop_kind(Kind::EmptyList).is_some() {
            return self.create(Kind::LabelList);
        }
        let ty = ty?;
        if self.kind(ty) != Kind::Type {
            return None;
        }
        let mut func_type = self.first_child(ty)?;
        if self.kind(func_type) == Kind::DependentGenericType {
            let c = self.child(func_type, 1)?;
            func_type = self.first_child(c)?;
        }
        if !matches!(
            self.kind(func_type),
            Kind::FunctionType
                | Kind::NoEscapeFunctionType
                | Kind::CalledOnceFunctionType
                | Kind::CalledAtMostOnceFunctionType
        ) {
            return None;
        }
        let mut idx = 0;
        for kinds in [
            &[Kind::SendingResultFunctionType][..],
            &[Kind::GlobalActorFunctionType],
            &[Kind::IsolatedAnyFunctionType],
            &[Kind::NonIsolatedCallerFunctionType],
            &[Kind::DifferentiableFunctionType],
            &[Kind::ThrowsAnnotation, Kind::TypedThrowsAnnotation],
            &[Kind::ConcurrentFunctionType],
            &[Kind::AsyncAnnotation],
        ] {
            if self
                .tree
                .child_kind(func_type, idx)
                .is_some_and(|k| kinds.contains(&k))
            {
                idx += 1;
            }
        }
        let parameter_type = self.child(func_type, idx)?;
        if self.kind(parameter_type) != Kind::ArgumentTuple {
            return None;
        }
        let params_type = self.first_child(parameter_type)?;
        if self.kind(params_type) != Kind::Type {
            return None;
        }
        let params = self.first_child(params_type)?;
        let num_params = if self.kind(params) == Kind::Tuple {
            self.num_children(params)
        } else {
            1
        };
        if num_params == 0 {
            return None;
        }
        let label_list = self.create(Kind::LabelList)?;
        let tuple = self
            .first_child(parameter_type)
            .and_then(|t| self.first_child(t));
        if self.is_old_function_type_mangling && tuple.is_none_or(|t| self.kind(t) != Kind::Tuple) {
            return Some(label_list);
        }
        let mut has_labels = false;
        for i in 0..num_params {
            let label = if self.is_old_function_type_mangling {
                let tuple = tuple?;
                let param = self.child(tuple, i)?;
                let found = self
                    .tree
                    .children(param)
                    .iter()
                    .position(|&c| self.kind(c) == Kind::TupleElementName);
                match found {
                    Some(pos) => {
                        let l = self.child(param, pos)?;
                        let text = String::from(self.tree.text(l));
                        self.tree.remove_child_at(param, pos);
                        self.create_text(Kind::Identifier, &text)
                    }
                    None => self.create(Kind::FirstElementMarker),
                }
            } else {
                self.pop_node()
            };
            let label = label?;
            let lk = self.kind(label);
            if lk != Kind::Identifier && lk != Kind::FirstElementMarker {
                return None;
            }
            self.tree.add_child(label_list, label);
            has_labels |= lk != Kind::FirstElementMarker;
        }
        if !has_labels {
            return self.create(Kind::LabelList);
        }
        if !self.is_old_function_type_mangling {
            self.tree.reverse_children(label_list, 0);
        }
        Some(label_list)
    }

    pub(super) fn pop_tuple(&mut self) -> N {
        let root = self.create(Kind::Tuple)?;
        if self.pop_kind(Kind::EmptyList).is_none() {
            loop {
                let first = self.pop_kind(Kind::FirstElementMarker).is_some();
                let elt = self.create(Kind::TupleElement)?;
                let v = self.pop_kind(Kind::VariadicMarker);
                self.add_child(Some(elt), v);
                if let Some(ident) = self.pop_kind(Kind::Identifier) {
                    let t = String::from(self.tree.text(ident));
                    let name = self.create_text(Kind::TupleElementName, &t)?;
                    self.tree.add_child(elt, name);
                }
                let ty = self.pop_kind(Kind::Type)?;
                self.tree.add_child(elt, ty);
                self.tree.add_child(root, elt);
                if first {
                    break;
                }
            }
            self.tree.reverse_children(root, 0);
        }
        self.create_type(Some(root))
    }

    /// The `[_] type...` lists that end at a `FirstElementMarker` (or are
    /// an `EmptyList`), into `root`, in order.
    pub(super) fn pop_types_into(&mut self, root: NodeId) -> Option<()> {
        if self.pop_kind(Kind::EmptyList).is_none() {
            loop {
                let first = self.pop_kind(Kind::FirstElementMarker).is_some();
                let ty = self.pop_kind(Kind::Type)?;
                self.tree.add_child(root, ty);
                if first {
                    break;
                }
            }
            self.tree.reverse_children(root, 0);
        }
        Some(())
    }

    pub(super) fn pop_pack(&mut self) -> N {
        let root = self.create(Kind::Pack)?;
        self.pop_types_into(root)?;
        self.create_type(Some(root))
    }

    pub(super) fn pop_sil_pack(&mut self) -> N {
        let root = match self.next_char() {
            b'd' => self.create(Kind::SILPackDirect)?,
            b'i' => self.create(Kind::SILPackIndirect)?,
            _ => return None,
        };
        self.pop_types_into(root)?;
        self.create_type(Some(root))
    }

    pub(super) fn pop_type_list(&mut self) -> N {
        let root = self.create(Kind::TypeList)?;
        self.pop_types_into(root)?;
        Some(root)
    }

    pub(super) fn pop_protocol(&mut self) -> N {
        if let Some(ty) = self.pop_kind(Kind::Type) {
            if self.num_children(ty) < 1 || !self.is_protocol_node(Some(ty), 0) {
                return None;
            }
            return Some(ty);
        }
        if let Some(r) = self.pop_kind(Kind::ProtocolSymbolicReference) {
            return Some(r);
        }
        if let Some(r) = self.pop_kind(Kind::ObjectiveCProtocolSymbolicReference) {
            return Some(r);
        }
        let name = self.pop_if(is_decl_name);
        let ctx = self.pop_context();
        let proto = self.create_with_children(Kind::Protocol, &[ctx, name]);
        self.create_type(proto)
    }

    /// Swift's `isProtocolNode`.
    pub(super) fn is_protocol_node(&self, n: N, depth: u32) -> bool {
        let (mut n, mut depth) = (n, depth);
        loop {
            let Some(id) = n else { return false };
            if depth > MAX_DEPTH {
                return false;
            }
            match self.kind(id) {
                Kind::Type => (n, depth) = (self.child(id, 0), depth + 1),
                Kind::Protocol
                | Kind::ProtocolSymbolicReference
                | Kind::ObjectiveCProtocolSymbolicReference => return true,
                _ => return false,
            }
        }
    }
}
