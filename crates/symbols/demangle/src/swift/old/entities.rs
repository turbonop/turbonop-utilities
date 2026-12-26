// SPDX-License-Identifier: Apache-2.0 WITH Swift-exception
// Translated from the Swift project's lib/Demangling/OldDemangler.cpp (see
// LICENSE-SWIFT at the crate root); the structure and names follow it.

//! Entities: functions, variables, and what is part of them.

use super::*;

impl OldDemangler<'_, '_> {
    pub(super) fn demangle_entity(&mut self, depth: u32) -> N {
        if self.too_deep(depth) {
            return None;
        }
        let is_static = self.next_if(b'Z');
        let basic = match self.peek() {
            b'F' => Kind::Function,
            b'v' => Kind::Variable,
            b'I' => Kind::Initializer,
            b'i' => Kind::Subscript,
            _ => return self.demangle_nominal_type(depth + 1),
        };
        self.pos += 1;
        let context = self.demangle_context(depth + 1)?;
        let mut has_type = true;
        let mut wrap_entity = false;
        let mut name = None;
        let c = self.peek();
        let consumed = !self.is_empty();
        self.pos += usize::from(consumed);
        let entity_kind = match c {
            b'D' => {
                has_type = false;
                Kind::Deallocator
            }
            b'Z' => {
                has_type = false;
                Kind::IsolatedDeallocator
            }
            b'd' => {
                has_type = false;
                Kind::Destructor
            }
            b'e' => {
                has_type = false;
                Kind::IVarInitializer
            }
            b'E' => {
                has_type = false;
                Kind::IVarDestroyer
            }
            b'C' => Kind::Allocator,
            b'c' => Kind::Constructor,
            b'a' | b'l' => {
                wrap_entity = true;
                let mutable = c == b'a';
                let k = match (self.next(), mutable) {
                    (b'O', true) => Kind::OwningMutableAddressor,
                    (b'o', true) => Kind::NativeOwningMutableAddressor,
                    (b'p', true) => Kind::NativePinningMutableAddressor,
                    (b'u', true) => Kind::UnsafeMutableAddressor,
                    (b'O', false) => Kind::OwningAddressor,
                    (b'o', false) => Kind::NativeOwningAddressor,
                    (b'p', false) => Kind::NativePinningAddressor,
                    (b'u', false) => Kind::UnsafeAddressor,
                    _ => return None,
                };
                name = Some(self.demangle_decl_name(depth + 1)?);
                k
            }
            b'g' | b'G' | b's' | b'm' | b'w' | b'W' | b'r' | b'M' => {
                wrap_entity = true;
                name = Some(self.demangle_decl_name(depth + 1)?);
                match c {
                    b'g' => Kind::Getter,
                    b'G' => Kind::GlobalGetter,
                    b's' => Kind::Setter,
                    b'm' => Kind::MaterializeForSet,
                    b'w' => Kind::WillSet,
                    b'W' => Kind::DidSet,
                    b'r' => Kind::ReadAccessor,
                    _ => Kind::ModifyAccessor,
                }
            }
            b'U' => {
                name = Some(self.demangle_index_as_node(Kind::Number)?);
                Kind::ExplicitClosure
            }
            b'u' => {
                name = Some(self.demangle_index_as_node(Kind::Number)?);
                Kind::ImplicitClosure
            }
            _ if basic == Kind::Initializer => {
                has_type = false;
                match c {
                    b'A' => {
                        name = Some(self.demangle_index_as_node(Kind::Number)?);
                        Kind::DefaultArgumentInitializer
                    }
                    b'i' => Kind::Initializer,
                    _ => return None,
                }
            }
            _ => {
                // (Not one of the above: put it back.)
                if consumed {
                    self.pos -= 1;
                }
                name = Some(self.demangle_decl_name(depth + 1)?);
                basic
            }
        };
        let entity = self.create(entity_kind)?;
        if wrap_entity {
            let storage = self.accessed_storage(context, name, has_type, depth)?;
            self.add(entity, storage);
        } else {
            self.add(entity, context);
            if let Some(nm) = name {
                self.add(entity, nm);
            }
            if has_type {
                let t = self.demangle_type(depth + 1)?;
                self.add(entity, t);
            }
        }
        if is_static {
            let s = self.create(Kind::Static)?;
            self.add(s, entity);
            return Some(s);
        }
        Some(entity)
    }

    /// The variable or subscript that an accessor is of.
    fn accessed_storage(&mut self, context: NodeId, mut name: N, has_type: bool, depth: u32) -> N {
        let mut is_subscript = false;
        if let Some(nm) = name {
            match self.kind(nm) {
                Kind::Identifier => {
                    if self.tree.text(nm) == "subscript" {
                        is_subscript = true;
                        name = None;
                    }
                }
                Kind::PrivateDeclName if self.tree.num_children(nm) > 1 => {
                    let c1 = self.tree.child(nm, 1)?;
                    if self.tree.text(c1) == "subscript" {
                        is_subscript = true;
                        let discriminator = self.tree.child(nm, 0)?;
                        let p = self.create(Kind::PrivateDeclName)?;
                        self.add(p, discriminator);
                        name = Some(p);
                    }
                }
                _ => {}
            }
        }
        let wrapped = self.create(if is_subscript {
            Kind::Subscript
        } else {
            Kind::Variable
        })?;
        self.add(wrapped, context);
        if !is_subscript && let Some(nm) = name {
            self.add(wrapped, nm);
        }
        if has_type {
            let t = self.demangle_type(depth + 1)?;
            self.add(wrapped, t);
        }
        if is_subscript && let Some(nm) = name {
            self.add(wrapped, nm);
        }
        Some(wrapped)
    }
}
